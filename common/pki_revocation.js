// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_revocation.js
//
// ===========================================================================
// REVOCATION: THE REGISTER, THE CRL, AND THE OCSP RESPONDER (2026-09-11).
//
// **THIS REVERSES THE LONGEST-STANDING "DELIBERATELY DOES NOT" ROW THIS
// SERVICE HAD ABOUT CERTIFICATES.** `common/pki.js` said, in as many words and
// on every surface that drew it: *nothing here is revoked, ever — this service
// publishes no CRL and answers no OCSP, so a certificate it issued is good
// until it expires.* Every page repeated it, and the *Take the key pair off*
// control was careful to say it stopped this service ACCEPTING what a key
// signed and did not stop the certificate chaining.
//
// It publishes a CRL and answers OCSP now, per CA, and the sentence that
// replaces the old one is narrower and worth reading twice:
//
//   **A CERTIFICATE THIS SERVICE ISSUED CAN NOW BE REVOKED, AND A RELYING
//   PARTY THAT CHECKS WILL SEE IT. NOTHING MAKES ANYBODY CHECK.**
//
// That is not a quibble. Revocation is a claim the ISSUER publishes and the
// VERIFIER consults, and this service only ever controls the first half — so
// the honest statement of what changed is that the claim is now publishable
// and reachable, not that a revoked certificate stops working. What it buys is
// exactly what a debugging tool is for: a client author can point their stack
// at a real CRL and a real OCSP responder, revoke something, and find out
// whether their stack noticed.
//
// ---------------------------------------------------------------------------
// A CRL PER CA, AND WHY NOT ONE PER REALM.
//
// A CRL is signed BY AN ISSUER and lists serial numbers ISSUED BY THAT ISSUER.
// One CRL per realm would therefore be a document with no valid issuer — the
// realm has an Intermediate and an Issuing CA per use case, and a serial is
// only unique within one of them. So every CA in the tree has a CRL of its
// own and an OCSP responder of its own, which is also what the request asked
// for.
//
// **THE ROOT AND THE INTERMEDIATES HAVE ONE TOO**, and they are not decoration:
// an Intermediate revokes Issuing CAs and the Root revokes Intermediates, which
// is what makes `reissue-use-case` and `build-scope` say something a relying
// party can act on rather than leaving the old authority silently valid.
//
// ---------------------------------------------------------------------------
// WHAT IS IN THE REGISTER AND WHAT IS NOT.
//
// One row per revoked certificate: the issuer it was minted by, its serial, the
// moment, and an RFC 5280 reason. **The certificate itself is not kept** — a
// CRL entry is a serial and a date, an OCSP answer is a status, and neither
// needs the document. That also keeps this register small enough to live in the
// same sealed `pki:<scope>` keystore row as the authorities it is about, which
// is `pki.js`'s placement argument applied once more: a second store would be a
// second thing to seal, purge with the realm, and share with a request worker.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `pki`,
// `crypto`, `realms`, `error_codes`, `keystore`, pkijs and asn1js; none
// of them requires it back. The X.509 engines are reached through
// `crypto.js` (#2647 P3), not required here.
// ===========================================================================

const bunyan = require('bunyan');
const asn1js = require('asn1js');
const pkijs = require('pkijs');
const config = require('./config');

const log = bunyan.createLogger({
  name: 'pki_revocation',
  level: config.value('global.logLevel')
});

const pki = require('./pki');
// THE ONE CRYPTOGRAPHIC MODULE (#453): the key identifiers, the OCSP CertID
// hashes, the Web Crypto engine pkijs signs with and the key it signs under.
// A leaf that requires nothing here; `pki.js` above requires it already.
const stsCrypto = require('./crypto');
// For DEFAULT_ID only. `pki.js` requires it already and it requires nothing
// here, so this is a cache hit and closes no cycle.
const realms = require('./realms');
// The error-code registry (a leaf). A refusal returned to a caller carries its
// code non-enumerably, so an OCSP answer or a console reply serialised whole
// never shows it; `pki/pki_service.ts` marks its response from `codeOf()`.
const errorCodes = require('./error_codes');
// No engine (#2647 P3): the key descriptions, the signature algorithms and
// the X.509 encoder's signature are `crypto.js`'s `keyMaterial…` and `x509…`
// functions, and pkijs's `sign()` and `verify()` are its `pkijsSignCrl()`,
// `pkijsSignOcspResponse()` and `pkijsVerifyCrl()`.
// A CA tier's key leased sealed-to-unsealed for one signature (#2361's
// follow-up). `keystore.js` requires nothing of this file.
const keystore = require('./keystore');

// ---------------------------------------------------------------------------
// THE RFC 5280 SECTION 5.3.1 REASON CODES.
//
// Written out rather than taken from a library because the VALUE is the wire
// format and the prose is what a console draws — and because two of them are
// traps worth naming where somebody chooses one:
//
//   * `7` is not a reason and never appears: the value is unused in the
//     standard and a CRL carrying it is refused by strict validators.
//   * `removeFromCRL` (8) is only meaningful on a DELTA CRL, which this service
//     does not publish. It is offered nowhere.
//
// `unspecified` (0) is the default, and RFC 5280 says a reason code extension
// with that value SHOULD be omitted — so it is: an entry with no reason is the
// specification's way of saying "no reason given", and writing one out would be
// a CRL that disagrees with the standard about its own default.
// ---------------------------------------------------------------------------
/**
 * The RFC 5280 section 5.3.1 revocation reasons, each `{ id, code, what }`.
 *
 * Value 7 is unused by the standard and `removeFromCRL` (8) is offered
 * nowhere, since this service publishes no delta CRL.
 */
const REASONS = [
  { id: 'unspecified', code: 0,
    what: 'No reason given. RFC 5280 section 5.3.1 says the reason code ' +
          'extension SHOULD be omitted for this value, so an entry revoked ' +
          'this way carries no reason at all — which is what "unspecified" ' +
          'means on the wire.' },
  { id: 'keyCompromise', code: 1,
    what: 'The private key is known or suspected to be in somebody else\'s ' +
          'hands. The one reason that says the certificate was never safe ' +
          'rather than merely no longer wanted.' },
  { id: 'cACompromise', code: 2,
    what: 'The CA\'s own key is compromised. Used on an Intermediate or an ' +
          'Issuing CA, and everything below it should be treated as ' +
          'compromised too.' },
  { id: 'affiliationChanged', code: 3,
    what: 'The subject\'s name or affiliation changed, so the certificate no ' +
          'longer says something true.' },
  { id: 'superseded', code: 4,
    what: 'A replacement was issued. **This is what this service uses when a ' +
          'certificate is rotated or reissued**, which is the commonest ' +
          'entry on any of these lists.' },
  { id: 'cessationOfOperation', code: 5,
    what: 'The subject has stopped doing whatever the certificate was for.' },
  { id: 'certificateHold', code: 6,
    what: 'Temporarily suspended. **The only reason that can be UNDONE** — ' +
          'everything else is permanent, and a validator is entitled to ' +
          'cache a permanent revocation for as long as the CRL says it is ' +
          'fresh.' },
  { id: 'privilegeWithdrawn', code: 9,
    what:
      'The subject is no longer entitled to what the certificate asserts.' },
  { id: 'aACompromise', code: 10,
    what: 'An attribute authority\'s key is compromised. Here for ' +
          'completeness: this service issues no attribute certificates.' }
];

// The routes whose answers carry the pki namespace's prose (#543): the
// reasons' sentences, which `GET /admin-api/pki` carries as each reason's
// `what` and each revoked entry's `reasonWhat`.
const PROSE_ROUTES = ['/admin-api/pki'];

/**
 * Extracts this module's part of the pki namespace (#543 phase 2b): what
 * each revocation reason means. The `**bold**` in two of them is kept: the
 * renderer strips the asterisks, and the translator is told to keep them.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY, for `pki.js`'s reason: this module is required beside it.
  const harvest = require('./server_prose').harvest;
  const out = harvest('revocation.reasons', REASONS, ['what']);
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The ids of `REASONS`, in order.
 */
const REASON_IDS = REASONS.map(function (one) { return one.id; });

/**
 * Looks up one revocation reason by its id.
 *
 * @param id - the reason id, such as `keyCompromise`
 * @returns the `REASONS` entry, or null when there is none
 */
function reason(id) {
  log.debug("Entering reason().");
  log.debug("Leaving reason().");
  return REASONS.filter(function (one) {
    return one.id === String(id || '');
  })[0] || null;
}

// ---------------------------------------------------------------------------
// EVERY CA IN THE TREE THAT HAS A CRL, WHICH IS EVERY CA IN THE TREE.
//
// `id` is what appears in a URL and in the register, and it is the pair
// (scope, ca) rather than a thumbprint: a thumbprint changes when the
// authority is reissued and the URL in every certificate it ever signed does
// not. So the endpoint outlives the key, which is what a CRL distribution
// point has to do.
// ---------------------------------------------------------------------------
/**
 * Lists every certificate authority that has a CRL: the service Root and,
 * for each built scope, its Intermediate and its Issuing CAs.
 *
 * @param scopeIds - the scopes (realm ids) to include
 * @returns entries `{ scope, ca, tier, label }`; `tier` holds the signing
 *   material
 */
function authorities(scopeIds) {
  log.debug('Entering authorities().');
  const out = [];
  const root = pki.serviceRoot();
  if (root) {
    out.push({ scope: pki.SERVICE_SCOPE, ca: 'root', tier: root,
               label: 'Root CA' });
  }
  (scopeIds || []).forEach(function (scopeId) {
    const scope = pki.describeScope(scopeId);
    if (!scope.built) {
      return;
    }
    const row = pki.rawRowFor(scopeId);
    out.push({ scope: String(scopeId), ca: 'intermediate',
               tier: row.intermediate,
               label: scope.label + ' Intermediate CA' });
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      out.push({ scope: String(scopeId), ca: useCaseId,
                 tier: row.issuing[useCaseId],
                 label: scope.label + ' ' +
                        ((pki.useCase(useCaseId) || {}).label || useCaseId) +
                        ' CA' });
    });
  });
  log.debug('Leaving authorities(). ' + out.length + ' of them.');
  return out;
}

// One authority by (scope, ca), with the signing material. Internal: what
// leaves this module is a CRL or an OCSP response, never a key.
/**
 * Finds one authority by scope and CA id, with its signing material.
 *
 * @param scopeId - the scope, ignored for the Root
 * @param caId - `root`, `intermediate` or an Issuing CA's use case id
 * @returns `{ scope, ca, tier }`, or null when there is no such authority
 */
function authorityFor(scopeId, caId) {
  log.debug("Entering authorityFor().");
  const id = String(caId || '');
  if (id === 'root') {
    const root = pki.serviceRoot();
    log.debug("Leaving authorityFor().");
    return root ? { scope: pki.SERVICE_SCOPE, ca: 'root', tier: root } : null;
  }
  const row = pki.rawRowFor(scopeId);
  if (!row) {
    log.debug("Leaving authorityFor().");
    return null;
  }
  if (id === 'intermediate') {
    log.debug("Leaving authorityFor().");
    return row.intermediate
      ? { scope: String(scopeId), ca: 'intermediate', tier: row.intermediate }
      : null;
  }
  const held = (row.issuing || {})[id];
  log.debug("Leaving authorityFor().");
  return held ? { scope: String(scopeId), ca: id, tier: held } : null;
}

// ---------------------------------------------------------------------------
// THE REGISTER.
//
// `revoked` on the scope's row: `{ '<ca>': [ { serialHex, revokedAt, reason,
// subject, note } ] }`. The Root's list lives on the SERVICE row, which is
// where the Root itself lives.
// ---------------------------------------------------------------------------
function rowFor(scopeId) {
  log.debug("Entering rowFor().");
  log.debug("Leaving rowFor().");
  return pki.rawRowFor(scopeId) || null;
}

/**
 * The scope whose row holds an authority's list. **THE ROOT'S IS THE SERVICE
 * ROW WHATEVER SCOPE A CALLER NAMES (#3228)**: `authorityFor()` always read
 * the one Root, while the list was read from and written to the row of the
 * scope passed in. So a revocation asked for at `ca=root` in a realm said
 * "revoked" and went where neither the Root's CRL nor its responder looks,
 * and the Root's list fetched under a realm's segment came back signed, newer
 * and without the Root's revocations. Every function here that takes a scope
 * and an authority reads it through this one.
 *
 * @param scopeId - the scope a caller named
 * @param caId - the authority's CA id
 * @returns the service scope for the Root, otherwise the scope as a string
 */
function owningScope(scopeId, caId) {
  log.debug("Entering owningScope().");
  log.debug("Leaving owningScope().");
  return String(caId) === 'root' ? pki.SERVICE_SCOPE : String(scopeId);
}

/**
 * Returns a copy of one authority's revocation list.
 *
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @returns the entries `{ serialHex, revokedAt, reason, reasonCode, subject,
 *   note }`, empty when there are none
 */
function listFor(scopeId, caId) {
  log.debug("Entering listFor().");
  const row = rowFor(owningScope(scopeId, caId));
  const held = (row && row.revoked) || {};
  log.debug("Leaving listFor().");
  return (held[String(caId)] || []).slice();
}

// A serial as this module compares them: lower case, no leading zeros, no
// separators. **A CRL and an OCSP request do not agree about the spelling of a
// serial** — one carries the DER integer and the other a hex string somebody
// typed — so every comparison in this file goes through here. Two spellings of
// one serial is a certificate that is revoked and reports as good.
/**
 * Normalises a serial for comparison: lower case, no separators, no leading
 * zeros.
 *
 * A CRL and an OCSP request spell a serial differently, so every comparison
 * goes through here.
 * @param text - a serial in any spelling
 * @returns the normalised hex serial, `0` when empty
 */
function normalSerial(text) {
  log.debug("Entering normalSerial().");
  const hex = String(text || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const trimmed = hex.replace(/^0+/, '');
  log.debug("Leaving normalSerial().");
  return trimmed || '0';
}

/**
 * Finds a serial on one authority's revocation list.
 *
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param serialHex - the serial, in any spelling
 * @returns the revocation entry, or null when it is not revoked
 */
function isRevoked(scopeId, caId, serialHex) {
  log.debug("Entering isRevoked().");
  const wanted = normalSerial(serialHex);
  log.debug("Leaving isRevoked().");
  return listFor(scopeId, caId).filter(function (one) {
    return normalSerial(one.serialHex) === wanted;
  })[0] || null;
}

// ---------------------------------------------------------------------------
// REVOKE ONE CERTIFICATE.
//
// **IT IS IDEMPOTENT AND THE EARLIER ENTRY WINS.** Revoking twice must not move
// the date: a validator is entitled to act on the first moment it was told
// about, and a second entry that pushed the date forward would be this service
// quietly saying the certificate was valid for longer than it claimed.
// ---------------------------------------------------------------------------
/**
 * Revokes one certificate issued by one authority, bumps that authority's
 * CRL number, saves the row and publishes the CRL to the directory soon.
 *
 * Idempotent: revoking again keeps the earlier entry and answers
 * `already: true`. A refusal is `{ ok: false, errors }` carrying an error
 * code.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param spec - `{ serialHex, reason, subject, note }`; the reason defaults
 *   to `superseded`
 * @returns `{ ok: true, entry, why }` on success, or a refusal
 */
function revoke(scopeId, caId, spec) {
  log.debug('Entering revoke(). scope=' + scopeId + ' ca=' + caId +
            ' serial=' + (spec && spec.serialHex));
  const id = owningScope(scopeId, caId);
  const authority = authorityFor(id, caId);
  if (!authority) {
    log.debug('Leaving revoke(). No such authority.');
    return errorCodes.mark({ ok: false,
             errors: ['There is no "' + caId + '" certificate authority in ' +
                      'that scope, so nothing it issued can be revoked by ' +
                      'it. A revocation is made BY AN ISSUER — a serial is ' +
                      'only unique within one.'] }, 'STS-PKI-0055');
  }
  const serialHex = normalSerial((spec || {}).serialHex);
  if (!serialHex || serialHex === '0') {
    log.debug('Leaving revoke(). No serial.');
    return errorCodes.mark({ ok: false,
             errors: ['A revocation names a SERIAL NUMBER. It is the only ' +
                      'thing a CRL entry and an OCSP answer have in common ' +
                      'with the certificate they are about.'] },
                           'STS-PKI-0056');
  }
  const chosen = reason((spec || {}).reason || 'superseded');
  if (!chosen) {
    log.debug('Leaving revoke(). Unknown reason.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + (spec || {}).reason + '" is not an RFC 5280 ' +
                      'revocation reason. They are ' + REASON_IDS.join(', ') +
                      '.'] }, 'STS-PKI-0057');
  }
  const already = isRevoked(id, caId, serialHex);
  if (already) {
    log.debug('Leaving revoke(). Already revoked.');
    return { ok: true, entry: describeEntry(already), already: true,
             why: 'That certificate was already revoked, at ' +
                  already.revokedAt + ', for "' + already.reason + '". The ' +
                  'entry is unchanged: a validator is entitled to act on the ' +
                  'first moment it was told about, and moving the date ' +
                  'forward would be this service saying the certificate was ' +
                  'valid for longer than it claimed.' };
  }
  const entry = {
    serialHex: serialHex,
    revokedAt: new Date().toISOString(),
    reason: chosen.id,
    reasonCode: chosen.code,
    subject: String((spec || {}).subject || ''),
    note: String((spec || {}).note || '')
  };
  // A LIVE SIGNING KEY'S CERTIFICATE, REVOKED SO THE KEY ROTATES (#1392).
  // The kid it was over is kept on the entry, and `pki.js` never certifies
  // that key again: it publishes this revoked certificate until it leaves.
  if ((spec || {}).rotatesKid) {
    entry.rotates = String(spec.rotatesKid);
  }
  const row = rowFor(id);
  if (!row) {
    log.debug("Leaving revoke().");
    return errorCodes.mark({ ok: false,
             errors: ['That scope holds no certificate authority.'] },
                           'STS-PKI-0055');
  }
  row.revoked = Object.assign({}, row.revoked || {});
  row.revoked[String(caId)] = listFor(id, caId).concat([entry]);
  // THE CRL NUMBER MOVES WITH EVERY CHANGE. RFC 5280 section 5.2.3 makes it
  // monotonic per issuer, and a validator uses it to tell a newer list from an
  // older one — so it is bumped HERE, where the list changes, rather than at
  // the moment a CRL is built. Two CRLs with one number and different contents
  // is the ambiguity that field exists to remove.
  row.crlNumbers = Object.assign({}, row.crlNumbers || {});
  row.crlNumbers[String(caId)] = (row.crlNumbers[String(caId)] || 0) + 1;
  // Outside the caller's unit: a revocation stays through a rollback.
  pki.recordOnRow(id, row);
  log.info('pki: certificate ' + serialHex + ' issued by the "' + caId +
           '" authority in "' + (id || 'default') + '" was REVOKED (' +
           chosen.id + '). It is on that authority\'s CRL and its OCSP ' +
           'responder answers `revoked` for it from now on. **NOTHING MAKES ' +
           'A RELYING PARTY CHECK** — what changed is that one which does ' +
           'will see it.');
  publishSoon(id, caId);
  statusChanged(id, caId, serialHex);
  log.debug('Leaving revoke(). Revoked.');
  return { ok: true, entry: describeEntry(entry),
           why: 'That certificate is revoked. It is on the ' + caId +
                ' authority\'s CRL and its OCSP responder answers `revoked` ' +
                'for it. **NOTHING MAKES A RELYING PARTY CHECK** — this ' +
                'service publishes the claim and cannot make anybody consult ' +
                'it, which is true of every certificate authority and is the ' +
                'whole reason a client author would point their stack here.' };
}

// ---------------------------------------------------------------------------
// A REVOCATION MADE BEFORE THE KEY WAS KNOWN TO ROTATE (#1392): the entry
// gains the kid it was over, and nothing else about it changes — not the
// date, not the reason, not the CRL number, since the list a relying party
// reads is the same. A revoke asked again of a live signing certificate
// whose first revoke did not rotate it (a queue refusal, or a revoke from
// before #1392) marks it so, and the rotation it queues then retires a key
// whose revoked certificate is never replaced by a fresh one.
// ---------------------------------------------------------------------------
/**
 * Records on an existing revocation entry the kid of the key that rotates
 * because of it.
 *
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param serialHex - the serial, in any spelling
 * @param kid - the key the certificate was over
 * @returns true when the entry now names that kid
 */
function markRotation(scopeId, caId, serialHex, kid) {
  log.debug("Entering markRotation().");
  const id = owningScope(scopeId, caId);
  const wanted = normalSerial(serialHex);
  const row = rowFor(id);
  if (!row || !kid) {
    log.debug("Leaving markRotation(). No row or no kid.");
    return false;
  }
  const list = listFor(id, caId);
  const at = list.findIndex(function (one) {
    return normalSerial(one.serialHex) === wanted;
  });
  if (at < 0) {
    log.debug("Leaving markRotation(). Not on the list.");
    return false;
  }
  if (list[at].rotates === String(kid)) {
    log.debug("Leaving markRotation(). Already marked.");
    return true;
  }
  const next = list.slice();
  next[at] = Object.assign({}, list[at], { rotates: String(kid) });
  row.revoked = Object.assign({}, row.revoked || {});
  row.revoked[String(caId)] = next;
  pki.recordOnRow(id, row);
  log.debug("Leaving markRotation(). Marked.");
  return true;
}

// ---------------------------------------------------------------------------
// A STATUS CHANGED IN THIS PROCESS, TOLD (#2254).
//
// The OCSP staple a listener sends (`tls/ocsp_stapling.ts`) is made from this
// register and kept until shortly before its nextUpdate, so a revocation made
// in the process holding the socket re-makes it at once rather than at the
// next run of `tls.ocsp-staple-refresh`. An OBSERVER, not a rule-3e slot: the
// stapling module requires this library in the ordinary direction. A
// revocation made in another process (a request worker, another node) reaches
// the staple at that job's next run, which reads the store's copy of the row.
// ---------------------------------------------------------------------------
const statusObservers = [];

/**
 * Registers a function told `(scopeId, caId, serialHex)` after a revocation
 * or a released hold in this process. A function that throws is logged and
 * the others are still told.
 *
 * @param fn - the observer
 */
function onStatusChange(fn) {
  log.debug("Entering onStatusChange().");
  if (typeof fn === 'function' && statusObservers.indexOf(fn) < 0) {
    statusObservers.push(fn);
  }
  log.debug("Leaving onStatusChange().");
}

function statusChanged(scopeId, caId, serialHex) {
  log.debug("Entering statusChanged().");
  statusObservers.forEach(function (fn) {
    try {
      fn(scopeId, caId, serialHex);
    } catch (e) {
      // An observer's failure is its own: the revocation is recorded and
      // published whatever it does.
      log.debug("Caught in statusChanged(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving statusChanged().");
}

// Undo a hold. **ONLY a hold**, because `certificateHold` is the one reason
// RFC 5280 defines as temporary — everything else is permanent, and a
// validator is entitled to cache a permanent revocation for as long as the
// CRL it read says it is fresh, so "unrevoking" one would produce a
// certificate this service calls good and half the world still calls revoked.
/**
 * Releases a `certificateHold`, taking the serial off the list and bumping
 * the CRL number.
 *
 * Any other reason is permanent under RFC 5280 and is refused, as is a
 * serial that is not revoked.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param serialHex - the held certificate's serial
 * @returns `{ ok: true, why }`, or `{ ok: false, errors }` with an error code
 */
function release(scopeId, caId, serialHex) {
  log.debug('Entering release(). serial=' + serialHex);
  const id = owningScope(scopeId, caId);
  const held = isRevoked(id, caId, serialHex);
  if (!held) {
    log.debug('Leaving release(). Not revoked.');
    return errorCodes.mark({ ok: false,
             errors: ['That serial is not on the ' + caId + ' authority\'s ' +
                      'revocation list.'] }, 'STS-PKI-0058');
  }
  if (held.reason !== 'certificateHold') {
    log.debug('Leaving release(). Not a hold.');
    return errorCodes.mark({ ok: false,
             errors: ['That certificate was revoked as "' + held.reason +
                      '", which RFC 5280 makes PERMANENT. Only a ' +
                      '`certificateHold` can be released: a validator is ' +
                      'entitled to cache a permanent revocation for as long ' +
                      'as the CRL it read says it is fresh, so undoing one ' +
                      'here would produce a certificate this service calls ' +
                      'good and half the world still calls revoked.'] },
                           'STS-PKI-0059');
  }
  const row = rowFor(id);
  row.revoked = Object.assign({}, row.revoked || {});
  row.revoked[String(caId)] = listFor(id, caId).filter(function (one) {
    return normalSerial(one.serialHex) !== normalSerial(serialHex);
  });
  row.crlNumbers = Object.assign({}, row.crlNumbers || {});
  row.crlNumbers[String(caId)] = (row.crlNumbers[String(caId)] || 0) + 1;
  pki.saveRow(id, row);
  if (id === pki.SERVICE_SCOPE && String(caId) === 'root') {
    // And off a row an earlier release kept it on, or the next start would
    // put it back (#3228). Saved in the caller's operation, as the row above
    // is, so both are committed or neither.
    ['', pki.PROCESS_SCOPE].forEach(function (from) {
      dropRootHolds(from, function (one) {
        return normalSerial(one.serialHex) === normalSerial(serialHex);
      }, pki.saveRow);
    });
  }
  log.info('pki: the hold on certificate ' + normalSerial(serialHex) +
           ' (' + caId + ', "' + (id || 'default') + '") was RELEASED.');
  publishSoon(id, caId);
  statusChanged(id, caId, normalSerial(serialHex));
  log.debug('Leaving release(). Released.');
  return { ok: true,
           why: 'The hold is released and that certificate is no longer on ' +
                'the CRL. **A validator that cached the earlier list still ' +
                'has it** until that list expires, which is what makes a ' +
                'hold the only reversible reason and still not an instant ' +
                'one.' };
}

// ---------------------------------------------------------------------------
// REVOCATIONS ON THE ROOT'S LIST THAT EARLIER RELEASES KEPT ON ANOTHER ROW
// (#3228). They were answered as made and never published. **WHICH ROW DECIDES
// WHAT THE START DOES (rcbj, 2026-12-24).** Only a service administrator could
// write the default realm's row or the process branch's, so those are ADOPTED:
// put on the Root's list with their own date and reason. Until #3174 another
// realm's own administrator could write that realm's row, and the Root's list
// is the service's to change, so those are only NAMED, for a service
// administrator to decide.
//
// ONCE, HOWEVER MANY NODES START TOGETHER: one at a time by a claim, each
// caught up with the store first. The claim is the GLOBAL tier's
// (`tiers.ROOT_REVOCATIONS_SCOPE`), as the row is, so it holds across cells.
// The time it has left is asked just before the write (`common/holder_lock.js`
// does the same), and the row's merge is a union by serial that keeps the
// earlier date (`pki_merge.js`), so a claim that lapsed all the same makes one
// entry of two.
//
// THE AUDIT ROWS GO WITH THE CHANGE, NOT WITH ITS COMMIT: from that moment
// this node serves the entries, and a write that failed is retried.
//
// **A HOLD LEAVES THE ROW IT WAS ON, AND ONLY ONCE THE ROOT'S LIST HAS
// COMMITTED.** Taken first, a write that failed would lose it. Left there, the
// first start after an administrator released it would adopt it again, so
// `release()` takes it off that row as well. Every other reason is permanent:
// the merge keeps it on the old row, and it is on the Root's list for good, so
// the next start passes it by.
// ---------------------------------------------------------------------------
const ROOT_ADOPTION_SCOPE = 'pki.root-revocations';
const ROOT_ADOPTION_TTL_MS = require('./properties').ROOT_ADOPTION_TTL_MS;
const ROOT_ADOPTION_WAIT_MS = 1000;
const ROOT_ADOPTION_SAFETY_MS =
  require('./properties').ROOT_ADOPTION_SAFETY_MS;

/**
 * Lists the revocations of the Root's certificates found on a row that is not
 * the Root's and that are not on the Root's list.
 *
 * @returns rows `{ scope, adoptable, serialHex, reason, revokedAt, entry }`
 */
function strayRootRevocations() {
  log.debug("Entering strayRootRevocations().");
  const out = [];
  // The process branch is one of them where it has a row.
  pki.knownScopes().forEach(function (id) {
    if (id === pki.SERVICE_SCOPE) {
      return;
    }
    const scope = String(id) === realms.DEFAULT_ID ? '' : String(id);
    const row = rowFor(id);
    ((row && row.revoked && row.revoked.root) || []).forEach(function (one) {
      if (!isRevoked(pki.SERVICE_SCOPE, 'root', one.serialHex)) {
        out.push({ scope: scope,
                   adoptable: scope === '' || scope === pki.PROCESS_SCOPE,
                   serialHex: normalSerial(one.serialHex),
                   reason: String(one.reason || ''),
                   revokedAt: String(one.revokedAt || ''), entry: one });
      }
    });
  });
  log.debug("Leaving strayRootRevocations(). " + out.length);
  return out;
}

// Everything this process has written so far, committed: '' or why not.
async function rootAdoptionCommitted() {
  log.debug("Entering rootAdoptionCommitted().");
  const persistence = require('../persistence/persistence');
  const answers = await persistence.commitThrough(
    persistence.writeGeneration());
  const failed = (Array.isArray(answers) ? answers : []).filter(
    function (one) {
      return one && one.error;
    })[0];
  log.debug("Leaving rootAdoptionCommitted().");
  return failed ? String(failed.error) : '';
}

// Takes the adoption's claim, waiting for a node that holds it no longer than
// the claim can live. `{ handle, at }`, or null.
async function rootAdoptionClaim() {
  log.debug("Entering rootAdoptionClaim().");
  const claims = require('../cluster/cluster_claims');
  const until = Date.now() + ROOT_ADOPTION_TTL_MS + ROOT_ADOPTION_WAIT_MS;
  let taken = null;
  let at = 0;
  do {
    if (taken) {
      await new Promise(function (resolve) {
        setTimeout(resolve, ROOT_ADOPTION_WAIT_MS);
      });
    }
    at = Date.now();
    taken = await claims.claim({ scope: ROOT_ADOPTION_SCOPE, realm: '',
                                 value: 'adopt', ttlMs: ROOT_ADOPTION_TTL_MS });
  } while (!taken.ok && taken.reason === 'used' && Date.now() < until);
  log.debug("Leaving rootAdoptionClaim(). " + taken.ok);
  return taken.ok ? { handle: taken.handle, at: at } : null;
}

// The holds of a row that are on the Root's list as well: adopted, and not yet
// taken off the row they were on, which a start that stopped between the two
// leaves behind.
function holdsLeftBehind(id) {
  log.debug("Entering holdsLeftBehind().");
  const row = rowFor(id);
  const list = (row && row.revoked && row.revoked.root) || [];
  log.debug("Leaving holdsLeftBehind().");
  return list.filter(function (one) {
    return one.reason === 'certificateHold' &&
           isRevoked(pki.SERVICE_SCOPE, 'root', one.serialHex);
  });
}

// Takes the holds `which` answers true for off the Root's entries of a row
// that is not the Root's, and saves the row with `save`.
function dropRootHolds(id, which, save) {
  log.debug("Entering dropRootHolds().");
  const row = rowFor(id);
  const list = (row && row.revoked && row.revoked.root) || [];
  const kept = list.filter(function (one) {
    return one.reason !== 'certificateHold' || !which(one);
  });
  if (kept.length !== list.length) {
    row.revoked = Object.assign({}, row.revoked, { root: kept });
    save(id, row);
  }
  log.debug("Leaving dropRootHolds(). " + (list.length - kept.length));
}

// Which of two entries for one serial is adopted: a permanent reason before a
// hold, then the earlier date.
function strongerOf(one, other) {
  log.debug("Entering strongerOf().");
  const hold = one.reason === 'certificateHold';
  log.debug("Leaving strongerOf().");
  if (hold !== (other.reason === 'certificateHold')) {
    return hold ? other : one;
  }
  return new Date(other.revokedAt) < new Date(one.revokedAt) ? other : one;
}

// Puts what may be adopted on the Root's list, with its audit rows. No await:
// nothing comes between the look and the change. Answers what was adopted.
function putOnRootList() {
  log.debug("Entering putOnRootList().");
  const found = {};
  strayRootRevocations().forEach(function (one) {
    if (one.adoptable) {
      found[one.serialHex] = found[one.serialHex]
        ? strongerOf(found[one.serialHex], one) : one;
    }
  });
  const adopted = Object.keys(found).map(function (serial) {
    return found[serial];
  });
  if (!adopted.length) {
    log.debug("Leaving putOnRootList(). None.");
    return adopted;
  }
  const row = rowFor(pki.SERVICE_SCOPE);
  row.revoked = Object.assign({}, row.revoked || {});
  row.revoked.root = listFor(pki.SERVICE_SCOPE, 'root').concat(
    adopted.map(function (one) {
      return Object.assign({}, one.entry);
    }));
  row.crlNumbers = Object.assign({}, row.crlNumbers || {});
  row.crlNumbers.root = (row.crlNumbers.root || 0) + 1;
  pki.recordOnRow(pki.SERVICE_SCOPE, row);
  adopted.forEach(function (one) {
    statusChanged(pki.SERVICE_SCOPE, 'root', one.serialHex);
    // A service administrator's change, made where they meant it.
    require('./audit').record({
      action: 'admin.change', protocol: 'PKI', channel: 'internal',
      outcome: 'success', target: one.serialHex,
      summary: 'A revocation an earlier release kept on the ' +
               (one.scope ? 'process branch' : 'default realm') +
               '\'s list was put on the Root\'s list',
      detail: 'Certificate ' + one.serialHex + ', ' + one.reason +
              ', revoked at ' + one.revokedAt + ' (#3228).' });
  });
  publishSoon(pki.SERVICE_SCOPE, 'root');
  log.warn(errorCodes.tag('STS-PKI-0339') + 'pki_revocation: ' +
           adopted.length + ' revocation(s) of a certificate the Root ' +
           'issued, kept on another row by an earlier release, were put on ' +
           'the Root\'s list with their own date and reason: ' +
           namedRevocations(adopted) + '.');
  log.debug("Leaving putOnRootList(). " + adopted.length);
  return adopted;
}

// The adoption, under the claim taken at `claimedAt`. Answers what was
// adopted, and why it is not finished where it is not.
async function adoptUnderClaim(claimedAt) {
  log.debug("Entering adoptUnderClaim().");
  const persistence = require('../persistence/persistence');
  if (persistence.clusterStore && persistence.clusterStore()) {
    await persistence.syncNow();
  }
  if (Date.now() > claimedAt + ROOT_ADOPTION_TTL_MS -
      ROOT_ADOPTION_SAFETY_MS) {
    log.debug("Leaving adoptUnderClaim(). Too little of the claim is left.");
    return { adopted: [], why: 'catching up with the store took longer than ' +
                               'the claim allows, so nothing was changed' };
  }
  const adopted = putOnRootList();
  let failed = await rootAdoptionCommitted();
  if (!failed) {
    ['', pki.PROCESS_SCOPE].forEach(function (id) {
      const done = holdsLeftBehind(id);
      dropRootHolds(id, function (one) {
        return done.indexOf(one) >= 0;
      }, pki.recordOnRow);
    });
    failed = await rootAdoptionCommitted();
  }
  log.debug("Leaving adoptUnderClaim(). " + adopted.length);
  return { adopted: adopted,
           why: failed ? 'the store did not commit it (' + failed + '); the ' +
                         'write is tried again, and a hold may still be on ' +
                         'the row it was on until the next start' : '' };
}

/**
 * The start's look at the revocations earlier releases kept off the Root's
 * list: puts those of the default realm and the process branch on it, and
 * names those of any other realm. A failure is logged and never thrown.
 *
 * @returns a promise of `{ adopted, named }`, the counts
 */
async function adoptRootRevocations() {
  log.debug("Entering adoptRootRevocations().");
  let adopted = 0;
  let why = '';
  try {
    const waiting = strayRootRevocations().some(function (one) {
      return one.adoptable;
    }) || holdsLeftBehind('').length > 0 ||
          holdsLeftBehind(pki.PROCESS_SCOPE).length > 0;
    if (waiting && authorityFor(pki.SERVICE_SCOPE, 'root')) {
      const taken = await rootAdoptionClaim();
      if (taken) {
        try {
          const done = await adoptUnderClaim(taken.at);
          adopted = done.adopted.length;
          why = done.why;
        } finally {
          await require('../cluster/cluster_claims').release(taken.handle);
        }
      } else {
        why = 'the claim could not be taken, so nothing was changed';
      }
    }
  } catch (e) {
    log.debug("Caught in adoptRootRevocations(): " + ((e && e.message) || e));
    why = (e && e.message) || String(e);
  }
  if (why) {
    log.warn(errorCodes.tag('STS-PKI-0340') + 'pki_revocation: putting the ' +
             'revocations an earlier release kept off the Root\'s list on it ' +
             'did not finish: ' + why + '. The next start looks again.');
  }
  const rest = strayRootRevocations().filter(function (one) {
    return !one.adoptable;
  });
  if (rest.length) {
    log.warn(errorCodes.tag('STS-PKI-0338') + 'pki_revocation: ' +
             rest.length + ' revocation(s) of a certificate the Root issued ' +
             'were kept on the row of a realm by an earlier release, and are ' +
             'on no published list: ' + namedRevocations(rest) + '. If one ' +
             'should be revoked, a service administrator revokes it again on ' +
             'Certificate authority, on the Root\'s list.');
  }
  log.debug("Leaving adoptRootRevocations(). " + adopted + ", " +
            rest.length);
  return { adopted: adopted, named: rest.length };
}

// The first ten of them, for a log line.
function namedRevocations(list) {
  log.debug("Entering namedRevocations().");
  log.debug("Leaving namedRevocations().");
  return list.slice(0, 10).map(function (one) {
    return one.serialHex + ' (' + one.reason + ', in "' +
           (one.scope || 'default') + '")';
  }).join(', ') + (list.length > 10 ? ' and more' : '');
}

/**
 * Describes a revocation entry for display, adding the reason's prose.
 *
 * @param one - a revocation entry
 * @returns `{ serialHex, revokedAt, reason, reasonCode, reasonWhat, subject,
 *   note }`, or null when given nothing
 */
function describeEntry(one) {
  log.debug("Entering describeEntry().");
  if (!one) {
    log.debug("Leaving describeEntry().");
    return null;
  }
  const chosen = reason(one.reason);
  log.debug("Leaving describeEntry().");
  return {
    serialHex: one.serialHex,
    revokedAt: one.revokedAt,
    reason: one.reason,
    reasonCode: one.reasonCode,
    reasonWhat: chosen ? chosen.what : '',
    subject: one.subject || '',
    note: one.note || ''
  };
}

// ---------------------------------------------------------------------------
// WHERE THE LISTS AND THE RESPONDERS ARE, IN TWO SCHEMES.
//
// **THE URL IS BUILT FROM CONFIGURATION AND NOT FROM A REQUEST, AND IT HAS TO
// BE.** These addresses go INSIDE certificates, and a certificate is minted at
// startup before any request exists — so `baseUrlOf(req)` is not available and
// would be the wrong answer anyway: a certificate is a durable document and
// the address in it must not depend on which Host header happened to be on the
// request that triggered the issue.
//
// **TWO SCHEMES, http AND ldap, SINCE 2026-09-13 — IT WAS THREE, AND https
// RATHER THAN http.** RFC 5280 section 8: *CAs SHOULD NOT include URIs that
// specify https, ldaps, or similar schemes in extensions*, because a relying
// party that checks revocation before it trusts a connection cannot fetch the
// answer over the connection it is checking — and the main port's own TLS
// certificate named its OCSP responder on that very listener. RFC 5019
// section 5 adds that an OCSP responder MUST support plain HTTP, and RFC 4516
// defines the `ldap` scheme and no other. So the http addresses name
// `pki.httpPort`, a plain listener that answers `/pki/` and nothing else
// (pki/pki_service.ts), and `ldaps://` is not written at all; the LDAPS
// listener still serves the same entries to anybody who asks it directly.
//
// **AND THE PORT IS THE ONE A CLIENT DIALS, WHICH IS NOT ALWAYS THE ONE THE
// LISTENER BOUND (2026-09-13).** This read `global.port` unconditionally, so a
// container listening on 8081 and published on host port 18081 put `:8081` in
// every certificate it issued — an address that answered nothing from where
// the certificate was read. Nothing inside a container can see the host side
// of its port mapping, so it is TOLD: `pki.distributionBaseUrl` whole, or
// `pki.distributionPort` beside the derived host. Every compose file here
// passes one of those.
// ---------------------------------------------------------------------------
/**
 * Returns the http base address written into certificates for CRLs, OCSP
 * and caIssuers.
 *
 * Built from configuration, never from a request: `pki.distributionBaseUrl`
 * when set, else the plain revocation listener (`pki.httpPort`), else the
 * main port in its own scheme.
 * @returns the base URL, with no trailing slash
 */
function httpBase() {
  log.debug("Entering httpBase().");
  const set = String(config.value('pki.distributionBaseUrl') || '').trim();
  if (set) {
    log.debug("Leaving httpBase(). pki.distributionBaseUrl");
    return set.replace(/\/+$/, '');
  }
  const host = (config.value('tls.hostnames') || ['localhost'])[0] ||
               'localhost';
  if (Number(config.value('pki.httpPort')) > 0) {
    log.debug("Leaving httpBase(). The plain-HTTP revocation listener.");
    return 'http://' + host + ':' +
           publishedPort('pki.distributionPort', 'pki.httpPort');
  }
  // No plain listener: the main port, in the scheme it answers in. That is
  // an https address whenever `global.https` is on, which section 8 advises
  // against — and it is still better than naming a port nothing is bound to.
  const scheme = config.value('global.https') ? 'https' : 'http';
  log.debug("Leaving httpBase(). The main port.");
  return scheme + '://' + host + ':' +
         publishedPort('pki.distributionPort', 'global.port');
}

// The plain-HTTP base in the AMBIENT realm (#210): what `httpBase()` names,
// with the realm's path prefix. SCEP is answered on that listener too, and
// the console, the API and the portal each hand a device this address.
/**
 * Returns `httpBase()` with the ambient realm's path prefix.
 *
 * @returns the base URL in the current realm
 */
function httpBaseInRealm() {
  log.debug("Entering httpBaseInRealm().");
  log.debug("Leaving httpBaseInRealm().");
  return httpBase() + realms.currentPrefix();
}

// A published port, or the listener's own where none was named. `port` is 0
// for "not set" and 0 is never a port anybody can dial, so it is the one value
// the fallback may treat as absent — the `0 || n` rule in the root CLAUDE.md is
// about settings where 0 is legal, and here it is not.
function publishedPort(settingKey, listenerKey) {
  log.debug("Entering publishedPort().");
  const named = Number(config.value(settingKey));
  log.debug("Leaving publishedPort().");
  return named > 0 ? named : config.value(listenerKey);
}

function ldapHost() {
  log.debug("Entering ldapHost().");
  const set = String(config.value('pki.distributionLdapHost') || '').trim();
  if (set) {
    log.debug("Leaving ldapHost().");
    return set;
  }
  log.debug("Leaving ldapHost().");
  return (config.value('tls.hostnames') || ['localhost'])[0] || 'localhost';
}

// The path segment a scope goes in. `*service` and `*process` cannot go in a
// URL as they are — a `*` is legal in a path and reads as a wildcard to
// everything that logs one — so they are spelled out.
/**
 * Returns the URL path segment for a scope: `service`, `process`, the realm
 * id, or `default` for the default realm.
 *
 * @param scopeId - the scope
 * @returns the path segment
 */
function scopeSegment(scopeId) {
  log.debug("Entering scopeSegment().");
  const id = String(scopeId);
  if (id === pki.SERVICE_SCOPE) {
    log.debug("Leaving scopeSegment().");
    return 'service';
  }
  if (id === pki.PROCESS_SCOPE) {
    log.debug("Leaving scopeSegment().");
    return 'process';
  }
  log.debug("Leaving scopeSegment().");
  return id || 'default';
}

/**
 * Turns a URL path segment back into a scope; the inverse of
 * `scopeSegment()`.
 *
 * @param segment - the path segment
 * @returns the scope id, `''` for `default`
 */
function scopeFromSegment(segment) {
  log.debug("Entering scopeFromSegment().");
  const one = String(segment || '');
  if (one === 'service') {
    log.debug("Leaving scopeFromSegment().");
    return pki.SERVICE_SCOPE;
  }
  if (one === 'process') {
    log.debug("Leaving scopeFromSegment().");
    return pki.PROCESS_SCOPE;
  }
  log.debug("Leaving scopeFromSegment().");
  return one === 'default' ? '' : one;
}

// The two CRL addresses for one authority (http and ldap — see above), the
// one OCSP address, the caIssuers address, and the directory DN.
//
// **THE LDAP FORM IS RFC 4516's AND THE ATTRIBUTE DESCRIPTION MATTERS.**
// `?certificateRevocationList;binary` is not decoration: RFC 4523 section 4
// says a CRL is carried in that attribute and the `;binary` transfer option is
// what tells the server to send DER rather than a string. An LDAP URI without
// it fetches nothing usable, and the failure is an empty attribute rather than
// an error.
/**
 * Returns every published address of one authority: the http and ldap CRL
 * addresses, the OCSP responder, caIssuers and the directory DN.
 *
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @returns `{ http, ldap, ocsp, caIssuers, dn }`
 */
function distributionPoints(scopeId, caId) {
  log.debug("Entering distributionPoints().");
  const segment = scopeSegment(owningScope(scopeId, caId));
  const file = segment + '/' + String(caId);
  const dn = crlDn(scopeId, caId);
  log.debug("Leaving distributionPoints().");
  return {
    http: httpBase() + '/pki/crl/' + file + '.crl',
    ldap: 'ldap://' + ldapHost() + ':' +
          publishedPort('pki.distributionLdapPort', 'ldap.port') + '/' +
          encodeURI(dn) + '?certificateRevocationList;binary',
    ocsp: httpBase() + '/pki/ocsp/' + file,
    caIssuers: httpBase() + '/pki/ca/' + file + '.cer',
    dn: dn
  };
}

// Where a CRL lives in the embedded directory. A container per scope under
// that realm's own subtree, because a CRL belongs to the realm whose authority
// signed it — exactly as `ou=applications` does.
//
// **THE TWO STARRED SCOPES GET AN `ou` OF THEIR OWN, AND FOR TWO DAYS THEY DID
// NOT (2026-09-13).** Both live in the DEFAULT realm's subtree, because they
// belong to no realm and that is the one subtree every process has — and the
// DN was `cn=<ca>,ou=crl,<default base>` for all three. So the PROCESS branch's
// Intermediate and the default realm's Intermediate, two authorities with two
// keys and two lists, were published to ONE entry, and whichever was written
// last was what the `ldap://` distribution points in BOTH
// authorities' certificates fetched. A relying party following one got a CRL
// signed by a different issuer, which it must reject (RFC 5280 section 6.3.3
// (b)) — so an LDAP revocation check of every TLS certificate this service
// serves failed, with nothing wrong on the HTTP path to compare it with.
//
// **THIS IS THE ONE DN BUILDER.** `ldap/ldap_server.js`'s `publishCrl()` writes
// to the DN this function answers rather than composing its own, because two
// builders is how the certificate's address and the entry's address came to
// agree while both being wrong.
/**
 * Returns the directory DN where one authority's CRL is published.
 *
 * The one DN builder; `ldap_server.js`'s `publishCrl()` writes to it. The
 * service and process scopes each get an `ou` of their own.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @returns the DN
 */
function crlDn(scopeId, caId) {
  log.debug("Entering crlDn().");
  const id = owningScope(scopeId, caId);
  const base = directoryBaseFor(id);
  let branch = '';
  if (id === pki.SERVICE_SCOPE) {
    branch = 'ou=service,';
  } else if (id === pki.PROCESS_SCOPE) {
    branch = 'ou=process,';
  }
  log.debug("Leaving crlDn().");
  return 'cn=' + String(caId) + ',' + branch + 'ou=crl,' + base;
}

// The directory slot, filled by `ldap/ldap_server.js` at its require time. It
// is an inverted hook for rule 3e's reason: only that module can answer what a
// realm's base DN is or write an entry, it is required at 21 so a require the
// other way would drag every `/ldap` route into the router ahead of it, and
// this file is a LEAF that anything may require.
let directory = null;

/**
 * Installs the directory slot, which `ldap/ldap_server.js` fills.
 *
 * Refused whole, with an error logged, unless both hooks are functions.
 * @param hooks - `{ publishCrl(scope, ca, der), baseDnFor(scope) }`, and
 *   optionally `publishedCrl(scope, ca)`, the DER an entry holds now (#639)
 * @returns true when installed, false when refused
 */
function setDirectory(hooks) {
  log.debug('Entering setDirectory().');
  if (!hooks || typeof hooks.publishCrl !== 'function' ||
      typeof hooks.baseDnFor !== 'function') {
    log.error(errorCodes.tag('STS-PKI-0060') + 'pki_revocation: a directory ' +
              'was offered without both publishCrl() and baseDnFor(). It was ' +
              'REFUSED WHOLE — a half-filled slot would leave the CRLs ' +
              'published over HTTP and silently absent from LDAP, which is ' +
              'the one failure a reader checking both schemes would not ' +
              'think to look for.');
    log.debug('Leaving setDirectory(). Refused.');
    return false;
  }
  directory = hooks;
  log.debug('Leaving setDirectory(). Installed.');
  return true;
}

// The directory installed now, or null — for a test that installs its own and
// must put back what was there (tests/CLAUDE.md, process-wide state).
/**
 * Returns the directory installed now, for a test that must restore it.
 *
 * @returns the installed hooks, or null
 */
function currentDirectory() {
  log.debug('Entering currentDirectory().');
  log.debug('Leaving currentDirectory().');
  return directory;
}

// Puts back what currentDirectory() answered, null included — which
// setDirectory() refuses, and which a test that found none must restore.
/**
 * Puts back what `currentDirectory()` answered, null included.
 *
 * @param hooks - the hooks to restore, or null
 */
function restoreDirectory(hooks) {
  log.debug('Entering restoreDirectory().');
  directory = hooks || null;
  log.debug('Leaving restoreDirectory().');
}

/**
 * Returns the directory base DN a scope's CRLs live under.
 *
 * Asks the installed directory; without one (or when it throws) the DN is
 * built from the realm's domain so that it stays stable across processes.
 * @param scopeId - the scope
 * @returns the base DN
 */
function directoryBaseFor(scopeId) {
  log.debug("Entering directoryBaseFor().");
  if (directory) {
    try {
      log.debug("Leaving directoryBaseFor().");
      return directory.baseDnFor(scopeId);
    } catch (e) {
      log.warn(errorCodes.tag('STS-PKI-0061') + 'pki_revocation: the ' +
                                                'directory could not say ' +
                                                'where the "' +
               scopeId + '" scope lives: ' + e.message);
    }
  }
  // No directory in this process. The DN is still built, because it appears in
  // a URL inside a certificate and that URL has to be stable whether or not
  // this particular process happens to hold a directory.
  const id = String(scopeId);
  // **THE DEFAULT REALM HAS TWO SPELLINGS AND BOTH ARE ITS BASE.** A caller
  // may pass `''` or the id `realmIdOf()` resolves it to, `default`, and until
  // 2026-09-12 only the first was recognised here — so a process holding no
  // directory named `dc=default,<base>` in every default-realm certificate
  // while `ldap_server.js`'s `baseDnFor()`, which publishes the list, answers
  // `<base>`. The URL was stable across processes only when all of them had a
  // directory, which is the one condition this fallback exists for not having.
  if (id === pki.SERVICE_SCOPE || id === pki.PROCESS_SCOPE || !id ||
      id === realms.DEFAULT_ID) {
    log.debug("Leaving directoryBaseFor().");
    return realms.baseDnOf(realms.DEFAULT_ID);
  }
  // The realm's own tree, from its domain — the answer `ldap_server.js`'s
  // `baseDnFor()` gives, since both ask `realms.baseDnOf()`. A realm this
  // process has not heard of yet answers the base it would have without a
  // domain of its own, which is what every realm had before domains existed.
  log.debug("Leaving directoryBaseFor().");
  return realms.baseDnOf(id) ||
    realms.baseDnOfDomain(id + '.' + realms.domainOf(realms.DEFAULT_ID));
}

/**
 * Revocation for the certificate authority: the register, the CRL and the
 * OCSP responder, per CA.
 *
 * A library: it registers no route. A certificate issued here can be
 * revoked and a relying party that checks will see it; nothing makes one
 * check.
 * @namespace
 */
module.exports = {
  signCrl: signCrl,
  signOcspResponse: signOcspResponse,
  REASONS: REASONS,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  REASON_IDS: REASON_IDS,
  reason: reason,
  authorities: authorities,
  authorityFor: authorityFor,
  owningScope: owningScope,
  strayRootRevocations: strayRootRevocations,
  adoptRootRevocations: adoptRootRevocations,
  listFor: listFor,
  isRevoked: isRevoked,
  markRotation: markRotation,
  normalSerial: normalSerial,
  revoke: revoke,
  release: release,
  describeEntry: describeEntry,
  distributionPoints: distributionPoints,
  crlDn: crlDn,
  scopeSegment: scopeSegment,
  scopeFromSegment: scopeFromSegment,
  httpBase: httpBase,
  httpBaseInRealm: httpBaseInRealm,
  setDirectory: setDirectory,
  currentDirectory: currentDirectory,
  restoreDirectory: restoreDirectory,
  directoryBaseFor: directoryBaseFor,
  // The CRL and OCSP halves below. Named here rather than assigned onto the
  // export after each half (#50, 2026-09-16): every one is a function
  // declaration, hoisted, so the object is the same at the end of the load,
  // and the type checker accepts one export object where it refuses an
  // assignment followed by additions.
  buildCrl: buildCrl,
  serialBytes: serialBytes,
  publishSoon: publishSoon,
  publishAll: publishAll,
  // Whether the directory's copy of a list is still the list (#639), for
  // its test.
  stillCurrent: stillCurrent,
  publishScopeSoon: publishScopeSoon,
  keepDirectoryCurrent: keepDirectoryCurrent,
  agreedCrlNumber: agreedCrlNumber,
  answerOcsp: answerOcsp,
  stapleFor: stapleFor,
  onStatusChange: onStatusChange,
  issuedHere: issuedHere,
  issuedList: issuedList
};

// ===========================================================================
// THE CRL ITSELF — RFC 5280 section 5, built with pkijs.
//
// **IT IS BUILT ON DEMAND AND NOT CACHED, WHICH IS A DECISION.** A CRL carries
// `thisUpdate` and `nextUpdate`, and a cached document would go on claiming a
// freshness window it no longer has — so the choice is between re-signing on
// every fetch and inventing an invalidation rule. Re-signing is one RSA
// signature over a list that is almost always empty, and this is a mock whose
// CRL is fetched by a person testing their client rather than by the internet.
// ===========================================================================
// **IT RETURNS AN ArrayBuffer AND NOT A Buffer, AND THAT IS NOT A STYLE
// CHOICE.** node allocates small Buffers out of a SHARED POOL, so `buf.buffer`
// is an ArrayBuffer holding other people's bytes with this one somewhere in
// the middle — and `pkijs.Certificate.fromBER(buf)` reads from offset zero of
// that pool. It parses *something*, without error, and what comes back is a
// certificate whose subject and public key belong to whatever was allocated
// before it.
//
// The symptom is as far from the cause as it gets: every OCSP answer came back
// `unknown` with "another issuer", because the issuer-name and issuer-key
// hashes were computed over a certificate nobody had asked about. Both hashes
// matched OpenSSL's perfectly when computed in a probe — which is what took
// the time.
function derFromPem(pem) {
  log.debug("Entering derFromPem().");
  const buf = Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, ''), 'base64');
  log.debug("Leaving derFromPem().");
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

// pkijs wants a Web Crypto engine. node 18+ has one on the global, which is
// what `common/crypto_impl/key_material.js` already relies on — this is the same
// initialisation, said again here because requiring that module for its side
// effect would be a dependency nobody could see. `crypto.js` hands the engine
// over since #453, as the one place this service touches node's crypto.
(function initEngine() {
  log.debug("Entering initEngine().");
  try {
    stsCrypto.installPkijsWebCrypto(pkijs);
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0062') + 'pki_revocation: the Web ' +
                                               'Crypto engine could not be ' +
                                               'installed: ' +
              e.message + '. CRLs and OCSP responses cannot be signed.');
  }
  log.debug("Leaving initEngine().");
})();

// The signature algorithm identifier for an issuer's key, as pkijs wants it.
// It is derived from the AUTHORITY'S key and not chosen, for the reason
// `common/pki.js` gives about certificates: a document whose declared
// algorithm and actual signature disagree is reported by every validator as a
// bad signature, naming neither.
function signingParamsFor(tier) {
  log.debug("Entering signingParamsFor().");
  const desc = stsCrypto.keyMaterialKeyAlg(tier.keyAlg) || {};
  const sig = stsCrypto.x509SigAlg(tier.signatureAlg) || {};
  if (desc.kind === 'ec') {
    log.debug("Leaving signingParamsFor().");
    return { name: 'ECDSA', hash: { name: sig.hash || 'SHA-256' } };
  }
  if (desc.kind === 'okp') {
    log.debug("Leaving signingParamsFor().");
    return { name: 'Ed25519' };
  }
  if (sig.pss) {
    log.debug("Leaving signingParamsFor().");
    return { name: 'RSA-PSS', hash: { name: sig.hash || 'SHA-256' },
             saltLength: 32 };
  }
  log.debug("Leaving signingParamsFor().");
  return { name: 'RSASSA-PKCS1-v1_5', hash: { name: sig.hash || 'SHA-256' } };
}

// ALGORITHMS PKIJS CANNOT SIGN (#1368, #1401). pkijs's `sign()` goes through
// Web Crypto, which has no post-quantum algorithm and no Ed25519: its
// `getSignatureParameters` throws `Parameter 'algorithm' is empty` for an
// Ed25519 key, which is what an Ed25519 authority's CRL did. `x509.js`
// already signs those certificates by hand. A CRL and an OCSP response do
// the same: the algorithm named with no parameters, the TBS encoded, its
// bytes signed by the engine.
//
// **THE TIER'S OWN KEY DECIDES, AND NOT `tier.signatureAlg`.** That is the
// signature ON the tier's certificate, made by its PARENT: an ML-DSA
// Intermediate under a classical Root carries the Root's algorithm and can
// sign only ML-DSA, and a classical tier under a post-quantum parent is the
// same mistake the other way round. A post-quantum key has exactly one
// algorithm, whose id is the key's. Ed25519 is the same shape.
const ED25519_OID = '1.3.101.112';

function engineSigAlgOf(tier) {
  log.debug("Entering engineSigAlgOf().");
  const sig = stsCrypto.x509SigAlg(tier && tier.keyAlg);
  if (!sig || (sig.kind !== 'pqc' && sig.kind !== 'okp')) {
    log.debug("Leaving engineSigAlgOf(). pkijs signs it.");
    return null;
  }
  // `sigAlg('ed25519')` carries no OID. The certificate path names this one.
  const named = sig.oid ? sig : Object.assign({ oid: ED25519_OID }, sig);
  log.debug("Leaving engineSigAlgOf(). " + named.id + ".");
  return named;
}

// THE KEY A TIER SIGNS WITH, UNSEALED ONCE PER SIGNATURE (#2361's review
// and its follow-up). `keystore.js` holds a CA tier's key SEALED and leases
// it for one use (`leaseTierKey()`): a KeyObject for a classical key, a
// Buffer of its DER for a post-quantum or composite one, zeroed by
// `release()` once the CRL or the OCSP answer is signed. An HSM key's
// reference comes back as it is. No PEM is made: reading the getter two or
// three times per OCSP answer — the HSM test, then the import — wrote the
// key out as text that often per request, which is what this replaced.
function signingKeyOf(tier) {
  log.debug("Entering signingKeyOf().");
  const lease = keystore.leaseTierKey(tier, 'privateKeyPem');
  const value = lease.key;
  const out = { object: null, der: null, pem: null, release: lease.release };
  if (value && stsCrypto.isKeyObject(value)) {
    out.object = value;
  } else if (value instanceof Uint8Array) {
    out.der = value;
  } else {
    out.pem = value || null;
  }
  log.debug("Leaving signingKeyOf(). " + lease.form + ".");
  return out;
}

// Whether the key is an HSM's, asked without making a PEM of a KeyObject.
function inHsm(key) {
  log.debug("Entering inHsm().");
  const out = !key.object && !key.der && stsCrypto.x509HeldExternally(key.pem);
  log.debug("Leaving inHsm(). " + out);
  return out;
}

async function engineSignature(tier, tbs, key) {
  log.debug("Entering engineSignature().");
  const sig = engineSigAlgOf(tier);
  // A post-quantum tier's key is unsealed into its DER, never a KeyObject
  // (`keystore.js`'s `sealTierKey()`), so only an EdDSA one hands the
  // object on.
  const value = await stsCrypto.x509SignBytes(sig,
    sig.kind !== 'pqc' && key.object ? key.object : (key.der || key.pem),
    null, tbs);
  log.debug("Leaving engineSignature().");
  return { algorithm: new pkijs.AlgorithmIdentifier({
             algorithmId: sig.oid }),
           value: new asn1js.BitString({ valueHex: Uint8Array.from(value)
             .buffer }) };
}

// A CA KEY IN THE HSM (ASVS 5.0.0 13.3.3, 2026-11-30). Its "PEM" is a
// reference Web Crypto cannot import, so a CRL or an OCSP answer it signs is
// made the engine's way below — the algorithm named, the TBS encoded, its
// octets signed — by `x509.signBytes()` (`crypto.js`'s `x509SignBytes()`),
// which hands them to the HSM through x509.js's external signer
// (`common/pki.js` fills it, through `crypto.js`). The algorithm is the
// one pkijs would have used for this tier (`signingParamsFor()`), so moving
// a key into the HSM changes no CRL's or OCSP answer's algorithm; an
// Ed25519 or post-quantum tier already takes the engine's path.
function heldSigAlgOf(tier) {
  log.debug("Entering heldSigAlgOf().");
  const params = signingParamsFor(tier);
  const bits = String((params.hash && params.hash.name) || 'SHA-256')
    .replace('SHA-', '');
  const id = params.name === 'ECDSA' ? 'sha' + bits + '-ecdsa'
    : params.name === 'RSA-PSS' ? 'sha' + bits + '-rsapss'
    : 'sha' + bits + '-rsa';
  log.debug("Leaving heldSigAlgOf(). " + id);
  return stsCrypto.x509SigAlg(id);
}

async function heldSignature(tier, tbs, key) {
  log.debug("Entering heldSignature().");
  const sig = heldSigAlgOf(tier);
  const value = await stsCrypto.x509SignBytes(sig, key.pem,
    stsCrypto.keyMaterialKeyAlg(tier.keyAlg), tbs);
  log.debug("Leaving heldSignature().");
  return { algorithm: stsCrypto.x509HeldAlgorithmIdentifier(sig),
           value: new asn1js.BitString({ valueHex: Uint8Array.from(value)
             .buffer }) };
}

async function signCrl(crl, tier) {
  log.debug("Entering signCrl().");
  const signer = signingKeyOf(tier);
  try {
    await signCrlUnder(crl, tier, signer);
  } finally {
    signer.release();
  }
  log.debug("Leaving signCrl().");
}

async function signCrlUnder(crl, tier, signer) {
  log.debug("Entering signCrlUnder().");
  if (!engineSigAlgOf(tier) && inHsm(signer)) {
    const sig = heldSigAlgOf(tier);
    crl.signature = stsCrypto.x509HeldAlgorithmIdentifier(sig);
    crl.signatureAlgorithm = stsCrypto.x509HeldAlgorithmIdentifier(sig);
    crl.tbsView = new Uint8Array(crl.encodeTBS().toBER());
    crl.signatureValue = (await heldSignature(tier, crl.tbsView,
                                              signer)).value;
    log.debug("Leaving signCrlUnder(). In the HSM.");
    return;
  }
  const engine = engineSigAlgOf(tier);
  if (engine) {
    // The TBS names the algorithm, so it is named before the bytes are made.
    const algorithm = new pkijs.AlgorithmIdentifier({
      algorithmId: engine.oid });
    crl.signature = algorithm;
    crl.signatureAlgorithm = algorithm;
    crl.tbsView = new Uint8Array(crl.encodeTBS().toBER());
    crl.signatureValue = (await engineSignature(tier, crl.tbsView,
                                                signer)).value;
    log.debug("Leaving signCrlUnder(). " + engine.id + ".");
    return;
  }
  const key = await importSigningKey(tier, signer);
  await stsCrypto.pkijsSignCrl(crl, key, signingParamsFor(tier).hash
    ? signingParamsFor(tier).hash.name : undefined);
  log.debug("Leaving signCrlUnder().");
}

async function signOcspResponse(basic, tier) {
  log.debug("Entering signOcspResponse().");
  const signer = signingKeyOf(tier);
  try {
    await signOcspResponseUnder(basic, tier, signer);
  } finally {
    signer.release();
  }
  log.debug("Leaving signOcspResponse().");
}

async function signOcspResponseUnder(basic, tier, signer) {
  log.debug("Entering signOcspResponseUnder().");
  if (!engineSigAlgOf(tier) && inHsm(signer)) {
    basic.tbsResponseData.tbsView = new Uint8Array(
      basic.tbsResponseData.toSchema(true).toBER());
    const held = await heldSignature(tier, basic.tbsResponseData.tbsView,
                                     signer);
    basic.signatureAlgorithm = held.algorithm;
    basic.signature = held.value;
    log.debug("Leaving signOcspResponseUnder(). In the HSM.");
    return;
  }
  const engine = engineSigAlgOf(tier);
  if (engine) {
    basic.tbsResponseData.tbsView = new Uint8Array(
      basic.tbsResponseData.toSchema(true).toBER());
    const signed = await engineSignature(tier,
                                         basic.tbsResponseData.tbsView,
                                         signer);
    basic.signatureAlgorithm = signed.algorithm;
    basic.signature = signed.value;
    log.debug("Leaving signOcspResponseUnder(). " + engine.id + ".");
    return;
  }
  const key = await importSigningKey(tier, signer);
  const params = signingParamsFor(tier);
  await stsCrypto.pkijsSignOcspResponse(basic, key,
    params.hash ? params.hash.name : undefined);
  log.debug("Leaving signOcspResponseUnder().");
}

async function importSigningKey(tier, signer) {
  log.debug("Entering importSigningKey().");
  const desc = stsCrypto.keyMaterialKeyAlg(tier.keyAlg);
  const params = signingParamsFor(tier);
  // The caller's lease (and its `release()`): this function is always
  // handed one, so it never unseals a key it would not release.
  const key = signer;
  // The KeyObject itself where the tier holds one (no PEM, no DER), the
  // leased DER otherwise; a PEM only for a key this process does not seal.
  const pkcs8 = key.object || key.der || derFromPem(key.pem);
  const algorithm = desc && desc.kind === 'ec'
    ? { name: 'ECDSA', namedCurve: desc.curve }
    : (desc && desc.kind === 'okp'
        ? { name: 'Ed25519' }
        : { name: params.name, hash: params.hash });
  log.debug("Leaving importSigningKey().");
  return stsCrypto.importPkcs8SigningKey(pkcs8, algorithm);
}

// How long a CRL claims to be fresh. Short by default and settable, because
// the interesting thing a client author does with this is revoke something and
// watch their stack notice — and a stack that cached a twenty-four hour list
// will not notice for twenty-four hours.
//
// **THE FLOOR IS THE ROW'S `min: 1` AND NOT A SECOND ONE HERE.** This read
// `Math.max(60, …)`, which silently turned every value from 1 to 59 — all of
// them accepted by `config.js` and drawn on the settings form as in force —
// into an hour. The cases that setting exists for are exactly the short ones.
// ---------------------------------------------------------------------------
// TIMES ARE WHOLE SECONDS, AND A CRL's ARE UTCTime UNTIL 2050 (2026-09-13).
//
// **A JavaScript `Date` carries milliseconds and asn1js WRITES them**, so an
// OCSP answer's `producedAt`, `thisUpdate` and `nextUpdate` went out as
// `20260913102536.003Z`. That is not DER: X.690 section 11.7 says a fraction
// omits trailing zeros, and RFC 5019 section 2.2.4 says an OCSP GeneralizedTime
// MUST NOT carry a fraction at all. OpenSSL reads it anyway, which is how it
// survived; stricter parsers refuse it. The CRL's revocation dates said
// `10:22:37` for a revocation the OCSP answer called `10:22:37.862`, which is
// the same instant stated two ways by one service.
//
// And RFC 5280 section 5.1.2.4 requires UTCTime through 2049 and
// GeneralizedTime from 2050. `type: 0` was written unconditionally, which is
// right until a CRL's nextUpdate crosses the century boundary — at which point
// UTCTime cannot express it at all.
// ---------------------------------------------------------------------------
function wholeSeconds(value) {
  log.debug("Entering wholeSeconds().");
  const ms = new Date(value).getTime();
  log.debug("Leaving wholeSeconds().");
  return new Date(Math.floor(ms / 1000) * 1000);
}

function crlTime(value) {
  log.debug("Entering crlTime().");
  const date = wholeSeconds(value);
  log.debug("Leaving crlTime().");
  return new pkijs.Time({ type: date.getUTCFullYear() < 2050 ? 0 : 1,
                          value: date });
}

function crlLifetimeMs() {
  log.debug("Entering crlLifetimeMs().");
  const minutes = Number(config.value('pki.crlLifetimeMinutes'));
  log.debug("Leaving crlLifetimeMs().");
  return Math.max(1, Number.isFinite(minutes) ? minutes : 60) * 60000;
}

// The last CRL number this process signed, per authority. See `buildCrl()`.
const lastCrlNumbers = new Map();

function crlNumberAt(scopeId, caId, whenMs) {
  log.debug("Entering crlNumberAt().");
  const key = String(scopeId) + '/' + String(caId);
  const previous = lastCrlNumbers.get(key) || 0;
  const number = Math.max(Math.floor(whenMs), previous + 1);
  lastCrlNumbers.set(key, number);
  log.debug("Leaving crlNumberAt().");
  return number;
}

// ---------------------------------------------------------------------------
// A CRL NUMBER NO NODE HAS USED FOR THIS AUTHORITY (2026-09-14, #46 section 1).
//
// `crlNumberAt()` above is monotonic IN ONE PROCESS and needs no coordination
// there, which was its whole argument. With several nodes signing one
// authority's list it is a clock per node: a node whose clock is a second
// behind signs a NEWER list with a LOWER number than one a client already
// holds, and RFC 5280 section 5.2.3 lets that client keep the older list.
//
// So where a store is shared the number is ADVANCED in it —
// `cluster/cluster_counters.js`, one conditional upsert that only ever moves a
// counter up — starting from this process's clock-based candidate and stepping
// past whatever another node already used. It never goes below what the clock
// scheme would have issued, so a list signed before this existed is still
// older. A store that cannot be asked answers null and the caller signs
// nothing: a duplicate or backwards number is exactly what this exists to stop.
//
// **ONLY WHERE `persistence.js` IS ALREADY LOADED**, read from require's cache
// rather than required: every running service has loaded it long before a CRL
// is built, and an in-process test of this module that never opened a store
// must not have one opened underneath it by requiring the store module.
// ---------------------------------------------------------------------------
/**
 * Agrees a CRL number no node has used for this authority.
 *
 * Where a store is shared, the number is advanced in it through
 * `cluster_counters.js`; otherwise the candidate is used as it is.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param candidate - this process's clock-based number
 * @returns the number to sign with, or null when the store refused or eight
 *   attempts were overtaken, in which case nothing should be signed
 */
async function agreedCrlNumber(scopeId, caId, candidate) {
  log.debug("Entering agreedCrlNumber().");
  const loaded = require.cache[require.resolve('../persistence/persistence')];
  const shared = loaded && loaded.exports &&
                 typeof loaded.exports.clusterStore === 'function' &&
                 loaded.exports.clusterStore();
  if (!shared) {
    log.debug("Leaving agreedCrlNumber(). One process's clock.");
    return candidate;
  }
  const counters = require('../cluster/cluster_counters');
  const key = String(scopeId) + '/' + String(caId);
  let wanted = candidate;
  for (let attempt = 0; attempt < 8; attempt++) {
    const answer = await counters.advance({ scope: 'pki.crlNumber', key: key,
                                            value: wanted, realm: '' });
    if (answer.ok) {
      lastCrlNumbers.set(key, Math.max(lastCrlNumbers.get(key) || 0, wanted));
      log.debug("Leaving agreedCrlNumber(). " + wanted);
      return wanted;
    }
    if (answer.reason !== 'behind') {
      log.error(errorCodes.tag('STS-PKI-0185') + 'pki_revocation: the "' +
                caId + '" CRL in "' + (String(scopeId) || 'default') + '" ' +
                'was not signed — the CRL number could not be advanced in ' +
                'the store: ' + (answer.why || answer.reason));
      log.debug("Leaving agreedCrlNumber(). The store refused.");
      return null;
    }
    wanted = Math.max(wanted, Number(answer.highest) + 1);
  }
  log.error(errorCodes.tag('STS-PKI-0185') + 'pki_revocation: the "' + caId +
            '" CRL in "' + (String(scopeId) || 'default') + '" was not ' +
            'signed — eight attempts to advance its number were overtaken by ' +
            'other nodes.');
  log.debug("Leaving agreedCrlNumber(). Overtaken.");
  return null;
}

// One revocation as a CRL entry (RFC 5280 section 5.1.2.6). Hot path: called
// once per revocation of every list built, so no Entering/Leaving pair — it
// would add two log lines per revoked certificate to every CRL signed.
function revokedEntryOf(one) {
  const revoked = new pkijs.RevokedCertificate();
  revoked.userCertificate = new asn1js.Integer({
    valueHex: serialBytes(one.serialHex)
  });
  revoked.revocationDate = crlTime(one.revokedAt);
  // THE REASON CODE, OMITTED FOR `unspecified` — see the REASONS table.
  if (one.reasonCode) {
    revoked.crlEntryExtensions = new pkijs.Extensions({
      extensions: [new pkijs.Extension({
        extnID: '2.5.29.21',
        critical: false,
        extnValue: new asn1js.Enumerated({ value: one.reasonCode })
          .toBER(false)
      })]
    });
  }
  return revoked;
}

/** Revocations made CRL entries between two turns of the loop (#704). */
const CommonProperties = require('./properties');
const CRL_BUILD_SLICE = CommonProperties.CRL_BUILD_SLICE;

// ONE SIGNING AT A TIME PER AUTHORITY IN A PROCESS (2026-11-10). Callers that
// ask for the same authority's list while one is being signed share it: the
// same DER, the same thisUpdate and so the same number, which RFC 5280
// section 5.2.3 allows. Without it, a burst of fetches or publications in one
// process made as many signatures, each advancing the cluster's CRL-number
// counter against the others. Dropped once settled, so nothing is cached.
// **Shared only while it would sign the same list**: the authority's
// certificate and its revocations are what the running signing started from,
// so a revocation made meanwhile gets a list of its own, never the one
// started before it.
const crlsInFlight = new Map();

// What a CRL of this authority would say now, for crlsInFlight: its
// certificate and every revocation, in order.
function crlInputsOf(scopeId, caId) {
  log.debug("Entering crlInputsOf().");
  const authority = authorityFor(scopeId, caId);
  if (!authority) {
    log.debug("Leaving crlInputsOf(). No authority.");
    return '';
  }
  const revoked = listFor(scopeId, caId).map(function (entry) {
    return normalSerial(entry.serialHex) + '|' +
      wholeSeconds(entry.revokedAt).getTime() + '|' +
      (Number(entry.reasonCode) || 0);
  }).sort().join(',');
  log.debug("Leaving crlInputsOf().");
  return String(authority.tier.certificatePem || '') + '\n' + revoked;
}

/**
 * Builds and signs one authority's CRL (RFC 5280 section 5).
 *
 * Built on demand and never cached, so `thisUpdate` and `nextUpdate` are
 * always true.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @returns `{ ok: true, der, count, crlNumber, thisUpdate, nextUpdate }`, or
 *   `{ ok: false, errors }` with an error code
 */
async function buildCrl(scopeId, caId) {
  log.debug('Entering buildCrl(). scope=' + scopeId + ' ca=' + caId);
  // One authority, one key: the CRL number counts under it too.
  const id = owningScope(scopeId, caId);
  const key = id + '/' + String(caId);
  const inputs = crlInputsOf(id, caId);
  const running = crlsInFlight.get(key);
  if (running && running.inputs === inputs) {
    log.debug('Leaving buildCrl(). Sharing the signing in flight.');
    return running.made;
  }
  const made = signNewCrl(id, caId);
  const entry = { inputs: inputs, made: made };
  crlsInFlight.set(key, entry);
  const forget = function () {
    if (crlsInFlight.get(key) === entry) {
      crlsInFlight.delete(key);
    }
  };
  made.then(forget, function (e) {
    log.debug('Caught in buildCrl(): ' + ((e && e.message) || e));
    forget();
  });
  log.debug('Leaving buildCrl().');
  return made;
}

async function signNewCrl(scopeId, caId) {
  log.debug('Entering signNewCrl(). scope=' + scopeId + ' ca=' + caId);
  const authority = authorityFor(scopeId, caId);
  if (!authority) {
    log.debug('Leaving signNewCrl(). No such authority.');
    return errorCodes.mark({ ok: false,
             errors: ['There is no "' + caId + '" certificate authority in ' +
                      'that scope.'] }, 'STS-PKI-0055');
  }
  const tier = authority.tier;
  const issuerCert = pkijs.Certificate.fromBER(derFromPem(tier.certificatePem));
  const crl = new pkijs.CertificateRevocationList();
  crl.version = 1;                       // v2, which is what an extension needs
  crl.issuer = issuerCert.subject;
  const now = wholeSeconds(Date.now());
  crl.thisUpdate = crlTime(now);
  crl.nextUpdate = crlTime(now.getTime() + crlLifetimeMs());

  // AN ENTRY AT A TIME, WITH A TURN OF THE LOOP EVERY CRL_BUILD_SLICE (#704).
  // `publishAll()` yields between lists; inside one, every revocation became
  // an ASN.1 object in one turn, which for an authority with a long list is
  // the whole list on the loop of the process running
  // `pki.crl-directory-refresh` — or answering a CRL fetch. The encoding of
  // the finished list stays one step.
  const entries = listFor(scopeId, caId);
  if (entries.length) {
    const built = [];
    for (let i = 0; i < entries.length; i++) {
      if (i > 0 && i % CRL_BUILD_SLICE === 0) {
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
      }
      built.push(revokedEntryOf(entries[i]));
    }
    crl.revokedCertificates = built;
  }

  // TWO EXTENSIONS, AND BOTH ARE LOAD-BEARING RATHER THAN DECORATION.
  //
  //   * `cRLNumber` (2.5.29.20) is how a validator tells a newer list from an
  //     older one. Without it two lists with different contents are
  //     indistinguishable, and a client that cached the wrong one has no way
  //     to find out.
  //   * `authorityKeyIdentifier` (2.5.29.35) is how it finds the certificate
  //     that signed this list when several share a subject — which is exactly
  //     what happens here every time an authority is reissued.
  //
  // **THE NUMBER CHANGES WITH EVERY SIGNING, AND UNTIL 2026-09-13 IT DID NOT.**
  // It was read from the register, which moved only on a revoke or a release —
  // and this function signs a NEW list, with a new `thisUpdate`, on every
  // fetch. RFC 5280 section 5.2.3 is explicit: *if the thisUpdate … in the two
  // CRLs are not identical, the CRL numbers MUST be different.* Two fetches two
  // seconds apart came back as two documents both calling themselves number 3.
  //
  // So it is `crlNumberAt()`: the signing instant in milliseconds, forced
  // above anything this process has already used for that authority. That is
  // monotonic with no coordination — which a counter in the shared register
  // would need, since several processes sign lists for one authority at once
  // — and it can never go below a number the register-based scheme issued,
  // because that one counted revocations and this one counts milliseconds.
  const number = await agreedCrlNumber(scopeId, caId,
                                       crlNumberAt(scopeId, caId, Date.now()));
  if (number === null) {
    log.debug('Leaving signNewCrl(). No CRL number the cluster agrees on.');
    return errorCodes.mark({ ok: false,
             errors: ['That CRL was not signed: the store that keeps CRL ' +
                      'numbers going up across this service\'s nodes could ' +
                      'not be asked, and a list whose number another node ' +
                      'may already have used is the ambiguity the number ' +
                      'exists to remove.'] }, 'STS-PKI-0185');
  }
  const extensions = [
    new pkijs.Extension({
      extnID: '2.5.29.20', critical: false,
      extnValue: new asn1js.Integer({ value: number }).toBER(false)
    })
  ];
  const akid = issuerCert.extensions && issuerCert.extensions.filter(
    function (one) { return one.extnID === '2.5.29.14'; })[0];
  // The ISSUER's subjectKeyIdentifier becomes this list's
  // authorityKeyIdentifier, which is the same value read from the other end.
  //
  // **AND WHERE THE ISSUER HAS NONE, THE IDENTIFIER IS COMPUTED — IT WAS
  // OMITTED.** RFC 5280 section 5.2.1: *conforming CRL issuers MUST use the key
  // identifier method, and MUST include this extension in all CRLs issued.* A
  // hierarchy built here always carries an SKI, but an authority brought in
  // through `importCa()` need not, and its lists silently lost the one
  // extension that lets a validator find their signer. Section 4.2.1.2's first
  // method is the SHA-1 of the subjectPublicKey BIT STRING's value, which is
  // what an SKI conventionally is.
  const keyIdentifier = akid
    ? Buffer.from(akid.parsedValue.valueBlock.valueHexView)
    : stsCrypto.sha1Digest('key-identifier', Buffer.from(
      issuerCert.subjectPublicKeyInfo.subjectPublicKey.valueBlock
        .valueHexView));
  extensions.push(new pkijs.Extension({
    extnID: '2.5.29.35', critical: false,
    extnValue: new asn1js.Sequence({
      value: [new asn1js.Primitive({
        idBlock: { tagClass: 3, tagNumber: 0 },
        valueHex: keyIdentifier
      })]
    }).toBER(false)
  }));
  crl.crlExtensions = new pkijs.Extensions({ extensions: extensions });

  try {
    await signCrl(crl, tier);
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0063') + 'pki_revocation: the "' + caId +
        '" ' +
        'CRL in "' +
              (String(scopeId) || 'default') + '" could not be signed: ' +
              e.message);
    log.debug('Leaving signNewCrl(). The signature failed.');
    return errorCodes.mark({ ok: false,
             errors: ['That CRL could not be signed: ' + e.message] },
                           'STS-PKI-0063');
  }
  const der = Buffer.from(crl.toSchema(true).toBER(false));
  log.debug('Leaving signNewCrl(). ' + entries.length + ' entry(ies), ' +
            der.length + ' bytes.');
  return { ok: true, der: der, count: entries.length, crlNumber: number,
           thisUpdate: now.toISOString(),
           nextUpdate: new Date(now.getTime() +
                                crlLifetimeMs()).toISOString() };
}

// A serial as DER integer bytes. **A LEADING ZERO IS ADDED WHERE THE TOP BIT
// IS SET**, because a DER INTEGER is signed and a serial with its high bit set
// would otherwise encode as a negative number — which is a different serial,
// and the certificate would be revoked in name only.
/**
 * Encodes a serial as DER INTEGER bytes, prefixing a zero byte when the top
 * bit is set so that it is not read as negative.
 *
 * @param serialHex - the serial, in any spelling
 * @returns an ArrayBuffer holding exactly the integer's bytes
 */
function serialBytes(serialHex) {
  log.debug("Entering serialBytes().");
  let hex = normalSerial(serialHex);
  if (hex.length % 2) {
    hex = '0' + hex;
  }
  const bytes = Buffer.from(hex, 'hex');
  if (bytes[0] & 0x80) {
    // **THE SLICE IS BOUNDED BY THE BUFFER'S OWN OFFSET AND LENGTH (fixed
    // 2026-09-14).** It was `.buffer.slice(0)` — and `Buffer.concat()` of a
    // few bytes allocates from node's shared 8 KB pool, so `.buffer` is THE
    // POOL: every CRL entry for a serial with its high bit set carried the
    // whole pool as its serial number — whatever this process had recently put
    // there, SQL text and change-log payloads among it, in a document served
    // to anybody. Found by `#46`'s two-node revocation probe, which read a
    // "serial" beginning `SELECT seq, origin, realm, key FROM sts_changes`.
    const padded = Buffer.concat([Buffer.from([0]), bytes]);
    log.debug("Leaving serialBytes().");
    return padded.buffer.slice(padded.byteOffset,
                               padded.byteOffset + padded.byteLength);
  }
  log.debug("Leaving serialBytes().");
  return bytes.buffer.slice(bytes.byteOffset,
                            bytes.byteOffset + bytes.byteLength);
}

// ---------------------------------------------------------------------------
// PUBLISH ONE AUTHORITY'S CRL INTO THE DIRECTORY, and every authority's at
// startup. Called after every revocation and from `pki.start()`, so the
// `ldap://` addresses in certificates resolve to a list that is current.
//
// **NOT AWAITED BY THE REVOCATION**, which is the same shape as every other
// write-behind in this service: a directory that could not take the entry must
// not be able to fail a revocation, and the register is the truth either way.
// ---------------------------------------------------------------------------
/**
 * Publishes one authority's CRL into the directory on the next turn, not
 * awaited.
 *
 * Does nothing when no directory is installed; a failure is logged and never
 * fails the caller.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 */
function publishSoon(scopeId, caId) {
  log.debug("Entering publishSoon(). " + scopeId + "/" + caId);
  // ONE PUBLICATION PER CHANGE, NOT TWO (2026-11-10). A revocation and a
  // release both save the scope's row, and `pki.saveRow()` already asks
  // publishScopeSoon() for that scope, which re-signs every list of it that
  // changed and leaves the rest. This signed the same authority's list a
  // second time beside it: under the fuzz gate's rebuilds, every superseded
  // certificate was two signings and two directory writes of a list that
  // grows, which every other process then applied from the change log
  // (STS-STORE-0039, STS-WORKER-0027). So it asks for the same coalesced
  // publication of the scope: a burst of revocations is one list per
  // authority that changed.
  publishScopeSoon(owningScope(scopeId, caId));
  log.debug("Leaving publishSoon().");
}

// ---------------------------------------------------------------------------
// A LIST ALREADY IN THE DIRECTORY THAT IS STILL THE LIST (#639, 2026-10-15).
//
// The start's publication (`pki.publishStartupCrls()`) signed and wrote every
// authority's list on every start of a front process — 279 lists on the
// 50.2M-entry stack: 279 signatures, 279 CRL numbers advanced in the store,
// 279 directory writes and their change rows, which every request worker then
// pulled and applied while it was starting. Most of them were the list the
// directory already held, signed minutes earlier by the start before or by
// the refresh job.
//
// It exists for the lists that are NOT: a store restored after downtime
// longer than a list lives, a branch rebuilt or a revocation made while the
// directory was not written, a lifetime changed. So a list is left alone
// only when the entry holds one that is, in every respect a relying party
// can see, what would be signed now:
//
//   * it verifies under the authority's CURRENT certificate (a rebuilt or
//     reissued authority's old list does not);
//   * it lists exactly the authority's revocations now — serial, date and
//     reason;
//   * it was made for the lifetime in force (`pki.crlLifetimeMinutes`), and
//     its `nextUpdate` is more than half a lifetime and a minute away. The
//     refresh job (`keepDirectoryCurrent()`) runs every half lifetime, so
//     the list kept is current until that job has replaced it.
//
// Anything else — no entry, an entry that does not parse, a verification that
// throws — is published as before. The refresh job publishes every list
// whatever it finds: it is what keeps them current, and this is only the
// start not redoing it.
// ---------------------------------------------------------------------------
// One revoked entry of a parsed CRL as `serial|date|reason`, the comparison
// `stillCurrent()` makes.
function revokedOfCrl(entry) {
  log.debug("Entering revokedOfCrl().");
  const serial = normalSerial(Buffer.from(
    entry.userCertificate.valueBlock.valueHexView).toString('hex'));
  let reasonCode = 0;
  ((entry.crlEntryExtensions && entry.crlEntryExtensions.extensions) || [])
    .forEach(function (one) {
      if (one.extnID === '2.5.29.21') {
        const parsed = asn1js.fromBER(one.extnValue.valueBlock.valueHexView)
          .result;
        if (parsed instanceof asn1js.Enumerated) {
          reasonCode = Number(parsed.valueBlock.valueDec) || 0;
        }
      }
    });
  log.debug("Leaving revokedOfCrl().");
  return serial + '|' + entry.revocationDate.value.getTime() + '|' +
    reasonCode;
}

/**
 * Whether the directory already holds an authority's list as it would be
 * signed now and current until the refresh job's next run.
 *
 * @param one - an authority, `{ scope, ca, tier }`
 * @param nowMs - the instant
 * @returns a promise of true when publishing it again would change nothing
 *   a relying party can see
 */
async function stillCurrent(one, nowMs) {
  log.debug("Entering stillCurrent(). " + one.scope + "/" + one.ca);
  if (!directory || typeof directory.publishedCrl !== 'function') {
    log.debug("Leaving stillCurrent(). No reader.");
    return false;
  }
  try {
    const held = directory.publishedCrl(one.scope, one.ca);
    if (!held || !held.length) {
      log.debug("Leaving stillCurrent(). None held.");
      return false;
    }
    const bytes = Buffer.from(held);
    const crl = pkijs.CertificateRevocationList.fromBER(
      bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length));
    const lifetime = crlLifetimeMs();
    const thisUpdate = crl.thisUpdate.value.getTime();
    const nextUpdate = crl.nextUpdate ? crl.nextUpdate.value.getTime() : 0;
    if (nextUpdate - thisUpdate !== lifetime || thisUpdate > nowMs + 60000 ||
        nextUpdate - nowMs <= lifetime / 2 + 60000) {
      log.debug("Leaving stillCurrent(). Not fresh for long enough.");
      return false;
    }
    const want = listFor(one.scope, one.ca).map(function (entry) {
      return normalSerial(entry.serialHex) + '|' +
        wholeSeconds(entry.revokedAt).getTime() + '|' +
        (Number(entry.reasonCode) || 0);
    }).sort();
    const have = (crl.revokedCertificates || []).map(revokedOfCrl).sort();
    if (JSON.stringify(want) !== JSON.stringify(have)) {
      log.debug("Leaving stillCurrent(). The revocations differ.");
      return false;
    }
    const issuer = pkijs.Certificate.fromBER(
      derFromPem(one.tier.certificatePem));
    const verified = await stsCrypto.pkijsVerifyCrl(crl, issuer);
    log.debug("Leaving stillCurrent(). " + (verified === true));
    return verified === true;
  } catch (e) {
    log.debug("Caught in stillCurrent(): " + ((e && e.message) || e));
    // Unreadable or unverifiable: published again, as before.
    log.debug("Leaving stillCurrent(). It could not be read.");
    return false;
  }
}

// **AND IT YIELDS BETWEEN LISTS (#617, 2026-10-14)**, which since #617 it
// does while the listener is answering. The signature itself is WebCrypto
// and already gave the loop a turn; the directory write after it is
// synchronous — the containers, the entry, its change-log journal — so a
// `setImmediate()` between lists makes sure a request, the heartbeat or the
// origin-claim renewal waits for at most ONE list's write, whatever a list's
// signature does. The total is unchanged.
/**
 * Builds and publishes the CRL of every authority in the given scopes, and
 * the Root's, into the directory, yielding to the event loop between lists.
 *
 * @param scopeIds - the scopes to publish
 * @param options - `unlessCurrent` to leave alone a list the directory
 *   already holds as it would be signed now (`stillCurrent()`, #639), and
 *   `counts`, an object given `kept` (how many were left alone)
 * @returns how many CRLs were published; 0 when there is no directory
 */
async function publishAll(scopeIds, options) {
  log.debug('Entering publishAll().');
  const o = options || {};
  if (!directory) {
    log.debug('Leaving publishAll(). No directory in this process.');
    return 0;
  }
  const all = authorities(scopeIds);
  let done = 0;
  let kept = 0;
  for (let i = 0; i < all.length; i++) {
    const one = all[i];
    if (i > 0) {
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
    try {
      if (o.unlessCurrent && await stillCurrent(one, Date.now())) {
        kept += 1;
        continue;
      }
      const made = await buildCrl(one.scope, one.ca);
      if (made.ok && directory.publishCrl(one.scope, one.ca, made.der)) {
        done += 1;
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0064') + 'pki_revocation: the "' +
          one.ca + '" ' +
          'CRL of "' +
                (one.scope || 'default') + '" could not be published: ' +
                e.message);
    }
  }
  if (o.counts) {
    o.counts.kept = kept;
  }
  log.debug('Leaving publishAll(). ' + done + ' published, ' + kept +
            ' kept.');
  return done;
}

// ---------------------------------------------------------------------------
// AND KEEP THEM CURRENT, WHICH NOTHING DID UNTIL 2026-09-13.
//
// A CRL says when it stops being fresh (`nextUpdate`, `pki.crlLifetimeMinutes`
// after it was signed), and RFC 5280 section 6.3.3 tells a relying party that
// a list past its `nextUpdate` does not settle anything. The HTTP distribution
// point signs a new one on every fetch, so it was always current; the
// DIRECTORY copy was written at startup and on a revocation and never again.
// **So an hour after start every `ldap://` distribution point
// in every certificate this service issues served an EXPIRED list**, and a
// branch built after startup — every realm created at runtime — had no entry
// at all until something on it was revoked. Nothing failed here; the failure
// is a relying party's, much later, reported as a revocation check it could
// not complete.
//
// Two mechanisms, and they are two because they answer two different events:
//
//   * **`publishScopeSoon()`**, called by `pki.js`'s `saveRow()` — the one
//     funnel every change to a branch goes through — so a branch built,
//     rebuilt or reissued is in the directory before anybody could have read
//     a certificate naming it. Coalesced per scope, because one build is
//     several saves.
//   * **`keepDirectoryCurrent()`**, which registers the scheduler job
//     `pki.crl-directory-refresh` (#49, 2026-09-22) at half the lifetime, so
//     a list is replaced long before its `nextUpdate` whatever happened to
//     the branch. Half rather than just under the whole, so a relying party
//     that fetched a moment before the refresh still holds a list with time
//     left on it.
//
// **IT WAS A `setInterval` IN EVERY PROCESS UNTIL 2026-09-22**, request
// workers included and with no coordination at all — every process signed
// and wrote every authority's list into the directory, which then carried
// each write to every other process. It is a CLUSTER job now
// (`cluster/scheduler.ts`): the scheduler's leader publishes once per slot,
// and the directory's own replication carries the entries everywhere else.
// ---------------------------------------------------------------------------
const scopesToPublish = new Map();
// A SCOPE BEING PUBLISHED NOW, and whether another call asked meanwhile
// (2026-11-10): at most one publication of a scope runs at a time in a
// process, and calls made while it runs become ONE more after it, so a burst
// of saves during a long publication is not a publication each.
const scopesPublishing = new Map();

/**
 * Publishes every CRL of one scope shortly, coalescing repeated calls.
 *
 * Called by `pki.js`'s `saveRow()`, so a branch built or reissued is in the
 * directory before a certificate naming it can be read.
 * @param scopeId - the scope; the service scope publishes the Root only
 */
function publishScopeSoon(scopeId) {
  log.debug("Entering publishScopeSoon().");
  const id = String(scopeId === undefined || scopeId === null ? '' : scopeId);
  if (!directory || scopesToPublish.has(id)) {
    log.debug("Leaving publishScopeSoon(). Nothing to do.");
    return;
  }
  const running = scopesPublishing.get(id);
  if (running) {
    running.again = true;
    log.debug("Leaving publishScopeSoon(). Once more after the one running.");
    return;
  }
  const timer = setTimeout(function () {
    scopesToPublish.delete(id);
    // The Root belongs to every scope's `authorities()` answer, so the
    // SERVICE scope itself is published by naming no branch at all.
    //
    // **UNLESS CURRENT (2026-11-10).** `authorities()` names the Root for
    // every scope, so every save of every branch re-signed the Root's list,
    // in every process: under the fuzz gate's `pki/build` calls, hundreds of
    // signings a minute in each worker, all advancing one shared CRL-number
    // counter. They lost to one another (STS-PKI-0185, 681 in one run), and
    // their store round trips kept the change-log pull waiting for a
    // connection past the read barrier's deadline (STS-STORE-0039,
    // STS-WORKER-0027). A list the directory already holds as it would be
    // signed now — the same revocations, verifying under the authority's
    // current certificate, fresh for over half its lifetime — is left alone;
    // a branch just built or rebuilt does not verify under its old list, and
    // a revocation changes the list, so both are still published at once.
    //
    // A CALL MADE WHILE THIS RUNS IS ONE MORE PASS OF THIS LOOP, not a new
    // timer: a publication that armed the next one would be a timer chain,
    // which the root CLAUDE.md refuses outside the scheduler
    // (tests/no_periodic_timers.js). The loop ends when a pass finishes with
    // no call made during it.
    const state = { again: false };
    scopesPublishing.set(id, state);
    const scopes = id === pki.SERVICE_SCOPE ? [] : [id];
    (async function () {
      do {
        state.again = false;
        try {
          await publishAll(scopes, { unlessCurrent: true });
        } catch (e) {
          log.error(errorCodes.tag('STS-PKI-0064') + 'pki_revocation: the ' +
                    'CRLs of the "' + (id || 'default') + '" scope could ' +
                    'not be published into the directory: ' +
                    ((e && e.message) || e));
        }
      } while (state.again);
    })().then(function () {
      scopesPublishing.delete(id);
    });
  }, 50);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  scopesToPublish.set(id, timer);
  log.debug("Leaving publishScopeSoon(). Scheduled.");
}

// The scheduler job's id (`cluster/scheduler.ts`).
const REFRESH_JOB = 'pki.crl-directory-refresh';

let refreshRegistered = false;

// The refresh's interval: half a list's lifetime, and never under a minute.
function refreshIntervalMs() {
  log.debug("Entering refreshIntervalMs().");
  log.debug("Leaving refreshIntervalMs().");
  return Math.max(60000, Math.floor(crlLifetimeMs() / 2));
}

// Registers the refresh with the scheduler, once per process. Answers true
// the first time and false afterwards — `pki.start()` calls it on every start
// and `tests/crl_directory_publication.js` holds it to that. Requires the
// scheduler LAZILY, for `revocationExtensionsFor()`'s reason: this file is
// loaded from inside `pki.js`, and `cluster/scheduler.ts` requires `helpers`.
/**
 * Registers the `pki.crl-directory-refresh` scheduler job, which re-signs
 * and republishes every CRL at half a list's lifetime.
 *
 * @returns true the first time in a process, false afterwards
 */
function keepDirectoryCurrent() {
  log.debug("Entering keepDirectoryCurrent().");
  if (refreshRegistered) {
    log.debug("Leaving keepDirectoryCurrent(). Already registered.");
    return false;
  }
  refreshRegistered = true;
  const scheduler = require('../cluster/scheduler');
  if (scheduler.job(REFRESH_JOB)) {
    log.debug("Leaving keepDirectoryCurrent(). Registered by another copy.");
    return false;
  }
  scheduler.register({
    id: REFRESH_JOB,
    title: 'CRL directory refresh',
    describe: 'Signs every authority\'s CRL again and writes it into the ' +
              'directory, at the ldap:// address every certificate names, ' +
              'so no directory copy is ever past its nextUpdate.',
    owner: 'common/pki_revocation.js',
    everyMs: refreshIntervalMs,
    off: function () {
      if (!config.value('pki.publishCrlToDirectory')) {
        return 'pki.publishCrlToDirectory is off';
      }
      return directory ? '' : 'no directory in this process';
    },
    run: function () {
      return publishAll(pki.knownScopes()).then(function (published) {
        return { published: published, scopes: pki.knownScopes().length };
      }).catch(function (e) {
        log.error(errorCodes.tag('STS-PKI-0064') + 'pki_revocation: the ' +
                  'directory copies of the CRLs could not be refreshed: ' +
                  ((e && e.message) || e) + '. An ldap:// distribution ' +
                  'point will serve a list past its nextUpdate.');
        throw e;
      });
    }
  });
  log.debug("Leaving keepDirectoryCurrent(). Every " + refreshIntervalMs() +
            "ms, on the scheduler.");
  return true;
}


// ===========================================================================
// THE OCSP RESPONDER — RFC 6960.
//
// **IT ANSWERS `unknown` FOR A CERTIFICATE IT CANNOT ACCOUNT FOR, AND THAT IS
// THE INTERESTING HALF.** A responder that answered `good` for anything it had
// not heard of would be worse than no responder at all: every certificate in
// the world would come back good, including revoked ones from another issuer.
// So the rule is the specification's — `good` only for a serial this authority
// actually issued and has not revoked, `revoked` for one on its list, and
// `unknown` for everything else.
//
// **THE RESPONSE IS SIGNED BY THE CA ITSELF**, which RFC 6960 section 4.2.2.2
// allows as the first of its three cases ("the CA who issued the certificate in
// question"). A delegated responder certificate — the `id-kp-OCSPSigning` case
// — is the other common arrangement and is deliberately not built: it would
// need its own key, its own certificate and its own `id-pkix-ocsp-nocheck`, and
// what it buys is keeping the CA key off the responder, which is a property a
// mock holding every key in one process cannot have anyway.
// ===========================================================================
function hashAlgorithmName(oid) {
  log.debug("Entering hashAlgorithmName().");
  const known = {
    '1.3.14.3.2.26': 'SHA-1',
    '2.16.840.1.101.3.4.2.1': 'SHA-256',
    '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512'
  };
  log.debug("Leaving hashAlgorithmName().");
  return known[String(oid)] || null;
}

// Whether a CertID in a request is about THIS authority: the hash of the
// issuer's name and the hash of its public key, both under the algorithm the
// REQUESTER chose. Computed rather than compared against a stored value,
// because the requester picks the digest and a responder that only knew SHA-1
// would answer `unknown` to every modern client.
async function certIdMatches(certId, issuerCert) {
  log.debug("Entering certIdMatches().");
  const hash = hashAlgorithmName(certId.hashAlgorithm.algorithmId);
  if (!hash) {
    log.debug("Leaving certIdMatches().");
    return false;
  }
  const nameDer = issuerCert.subject.toSchema().toBER(false);
  const keyDer = issuerCert.subjectPublicKeyInfo.subjectPublicKey.valueBlock
    .valueHexView;
  const nameHash = stsCrypto.ocspCertIdHash(hash, nameDer);
  const keyHash = stsCrypto.ocspCertIdHash(hash, keyDer);
  const gotName = Buffer.from(certId.issuerNameHash.valueBlock.valueHexView);
  const gotKey = Buffer.from(certId.issuerKeyHash.valueBlock.valueHexView);
  log.debug("Leaving certIdMatches().");
  return nameHash.equals(gotName) && keyHash.equals(gotKey);
}

function serialOf(certId) {
  log.debug("Entering serialOf().");
  log.debug("Leaving serialOf().");
  return Buffer.from(certId.serialNumber.valueBlock.valueHexView)
    .toString('hex');
}

// The two responses that carry no data, built by hand because pkijs's
// `OCSPResponse` wants a status and nothing else for them. RFC 6960 section
// 4.2.1: `malformedRequest` is 1 and `unauthorized` is 6.
function bareResponse(status) {
  log.debug("Entering bareResponse().");
  const response = new pkijs.OCSPResponse();
  response.responseStatus.valueBlock.valueDec = status;
  log.debug("Leaving bareResponse().");
  return Buffer.from(/** @type {any} */ (response).toSchema(true).toBER(false));
}

// How many octets a request's nonce is. RFC 8954 section 2.1 makes the
// extension value the DER of `Nonce ::= OCTET STRING (SIZE(1..32))`; a client
// that put the raw octets in without the inner OCTET STRING is answered on
// the size of what it sent, rather than refused for the wrapping.
function nonceSize(extension) {
  log.debug("Entering nonceSize().");
  const bytes = extension.extnValue.valueBlock.valueHexView;
  const parsed = asn1js.fromBER(bytes.slice().buffer);
  if (parsed.offset === bytes.byteLength &&
      parsed.result instanceof asn1js.OctetString) {
    log.debug("Leaving nonceSize().");
    return parsed.result.valueBlock.valueHexView.byteLength;
  }
  log.debug("Leaving nonceSize(). Not wrapped in an OCTET STRING.");
  return bytes.byteLength;
}

// ---------------------------------------------------------------------------
// **A SERIAL THIS NODE HAS NO RECORD OF IS ASKED OF THE STORE BEFORE IT IS
// CALLED `unknown` (#162, 2026-10-05).**
//
// The process branch is ONE authority for the cluster (rcbj's decision on
// #162): its row is shared, every node signs its own listener certificate
// under the one TLS Issuing CA with a key it made itself, and the merge keeps
// every serial (`pki_merge.js` — a slot is first writer wins and the serial it
// displaced goes to `issuedKeyPairs`). So the register is right. What was not
// is WHEN a node reads it: the row another node wrote reaches this one on the
// change log, `persistence.pollInterval` later, and the listener certificate
// names the SERVICE's address, so a balancer may hand the question to a node
// that has not caught up. Seconds after a cluster started, that node answered
// `unknown` about the other node's listener — correct for what it held, and
// wrong for the authority (`sts_pki_distribution_points`, cluster mode).
//
// No node's own address is ever the answer (rcbj, #162: nothing published
// names a node). Every node answers for every node's certificate, from the
// row the store holds: where this node would say `unknown` for want of a
// record, it lands its own writes of the row and takes the store's, ONCE per
// request, and answers again. `pki.refreshScope()` does nothing where the row
// is not merged — development, a single process, nothing to catch up with.
//
// **COALESCED PER SCOPE.** The responder is anonymous, and every serial
// nobody issued takes this path, so concurrent questions share the read in
// flight: at most one read of one row per scope at a time, whatever arrives.
// ---------------------------------------------------------------------------
const storeReadsInFlight = new Map();

function catchUpWithTheStore(scopeId) {
  log.debug("Entering catchUpWithTheStore(). scope=" + scopeId);
  const id = String(scopeId);
  if (typeof pki.refreshScope !== 'function') {
    log.debug("Leaving catchUpWithTheStore(). No refresh in this pki.");
    return Promise.resolve(null);
  }
  if (storeReadsInFlight.has(id)) {
    log.debug("Leaving catchUpWithTheStore(). Sharing the read in flight.");
    return storeReadsInFlight.get(id);
  }
  const reading = Promise.resolve().then(function () {
    return pki.refreshScope(id);
  }).then(function (answer) {
    storeReadsInFlight.delete(id);
    return answer;
  }, function (e) {
    // The store could not be read. What this node holds is still an answer
    // RFC 6960 allows (`unknown`), so it is given rather than an error.
    log.debug("Caught in catchUpWithTheStore(): " + ((e && e.message) || e));
    storeReadsInFlight.delete(id);
    return null;
  });
  storeReadsInFlight.set(id, reading);
  log.debug("Leaving catchUpWithTheStore(). Reading the row.");
  return reading;
}

/**
 * Answers an OCSP request (RFC 6960) for one authority, signed by the CA
 * itself.
 *
 * `good` only for a serial this authority issued and has not revoked,
 * `revoked` for one on its list, `unknown` otherwise. A request that cannot
 * be answered gets a bare OCSP error status rather than a thrown error.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param requestDer - the DER-encoded OCSPRequest, as a Buffer
 * @returns `{ ok: true, der, status }`, with `answers`, `thisUpdate` and
 *   `nextUpdate` when the status is `successful`
 */
async function answerOcsp(scopeId, caId, requestDer) {
  log.debug('Entering answerOcsp(). scope=' + scopeId + ' ca=' + caId);
  const authority = authorityFor(scopeId, caId);
  if (!authority) {
    log.debug('Leaving answerOcsp(). No such authority.');
    // `unauthorized` rather than `unknown`: there is no responder at this
    // address at all, which is a different thing from a responder that has not
    // heard of a certificate.
    return errorCodes.mark({ ok: true, der: bareResponse(6),
                             status: 'unauthorized' }, 'STS-PKI-0065');
  }
  let request;
  try {
    request = pkijs.OCSPRequest.fromBER(
      requestDer.buffer.slice(requestDer.byteOffset,
                              requestDer.byteOffset + requestDer.byteLength));
  } catch (e) {
    log.debug("Caught in answerOcsp(): " + ((e && e.message) || e));
    log.debug('Leaving answerOcsp(). Malformed request.');
    return errorCodes.mark({ ok: true, der: bareResponse(1),
                             status: 'malformedRequest' }, 'STS-PKI-0066');
  }
  const tier = authority.tier;
  const issuerCert = pkijs.Certificate.fromBER(derFromPem(tier.certificatePem));
  const wanted = (request.tbsRequest.requestList || []);
  // ---------------------------------------------------------------------
  // THE NONCE'S SIZE IS CHECKED BEFORE ANYTHING IS ANSWERED (RFC 8954).
  //
  // Section 2.1: *a server MUST reject any OCSP request that has a nonce …
  // of either 0 octets or more than 32 octets with the malformedRequest
  // OCSPResponseStatus.* It was echoed whatever its size, so a request
  // carrying a megabyte-shaped nonce (bounded only by the endpoint's 64KB
  // cap) got it signed back, and an empty one got an empty one.
  // ---------------------------------------------------------------------
  const asked = request.tbsRequest.requestExtensions || [];
  const nonce = asked.filter(function (one) {
    return one.extnID === '1.3.6.1.5.5.7.48.1.2';
  })[0];
  if (nonce) {
    const size = nonceSize(nonce);
    if (size < 1 || size > 32) {
      log.debug('Leaving answerOcsp(). A nonce of ' + size + ' octet(s).');
      return errorCodes.mark({ ok: true, der: bareResponse(1),
                               status: 'malformedRequest' }, 'STS-PKI-0132');
    }
  }
  // WHOLE SECONDS — see `wholeSeconds()`.
  const now = wholeSeconds(Date.now());
  const responses = [];
  const reported = [];
  // Whether this request has already asked the store (#162, above).
  let caughtUp = false;
  for (let i = 0; i < wanted.length; i++) {
    const certId = wanted[i].reqCert;
    const single = new pkijs.SingleResponse();
    single.certID = certId;
    single.thisUpdate = now;
    single.nextUpdate = wholeSeconds(now.getTime() + crlLifetimeMs());
    const mine = await certIdMatches(certId, issuerCert);
    const serial = serialOf(certId);
    if (!mine) {
      // NOT THIS AUTHORITY'S CERTIFICATE. `unknown`, which is the honest
      // answer and the one the specification asks for — answering `good`
      // would make this responder vouch for every issuer in the world.
      single.certStatus = new asn1js.Primitive(/** @type {any} */ ({
        idBlock: { tagClass: 3, tagNumber: 2 }, lenBlockLength: 1
      }));
      reported.push({ serial: serial, status: 'unknown',
                      why: 'another issuer' });
      responses.push(single);
      continue;
    }
    // NO RECORD HERE YET: ask the store once before saying `unknown` — it may
    // be another node's listener, written a moment ago (#162, above).
    if (!caughtUp && !isRevoked(scopeId, caId, serial) &&
        !issuedHere(scopeId, caId, serial)) {
      caughtUp = true;
      await catchUpWithTheStore(owningScope(scopeId, caId));
    }
    const revoked = isRevoked(scopeId, caId, serial);
    if (revoked) {
      const info = new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 1 },
        value: [new asn1js.GeneralizedTime({
          valueDate: wholeSeconds(revoked.revokedAt)
        })]
      });
      if (revoked.reasonCode) {
        info.valueBlock.value.push(new asn1js.Constructed({
          idBlock: { tagClass: 3, tagNumber: 0 },
          value: [new asn1js.Enumerated({ value: revoked.reasonCode })]
        }));
      }
      single.certStatus = info;
      reported.push({ serial: serial, status: 'revoked',
                      reason: revoked.reason });
      responses.push(single);
      continue;
    }
    // **`good` ONLY FOR A SERIAL THIS AUTHORITY REALLY ISSUED.** Anything else
    // is `unknown`: a responder that answered `good` for a certificate it has
    // no record of is a responder that vouches for forgeries.
    if (!issuedHere(scopeId, caId, serial)) {
      single.certStatus = new asn1js.Primitive(/** @type {any} */ ({
        idBlock: { tagClass: 3, tagNumber: 2 }, lenBlockLength: 1
      }));
      reported.push({ serial: serial, status: 'unknown',
                      why: 'no record of that serial' });
      responses.push(single);
      continue;
    }
    single.certStatus = new asn1js.Primitive(/** @type {any} */ ({
      idBlock: { tagClass: 3, tagNumber: 0 }, lenBlockLength: 1
    }));
    reported.push({ serial: serial, status: 'good' });
    responses.push(single);
  }

  // ---------------------------------------------------------------------
  // **NOT ONE OF THESE IS THIS AUTHORITY'S CERTIFICATE: `unauthorized`.**
  //
  // It answered a SIGNED `unknown` for each, which a client cannot verify:
  // RFC 6960 section 2.2 says the signing key MUST belong to the CA that
  // issued the certificate in question (or a responder that CA delegated
  // to), and this CA issued none of them — so OpenSSL reports *missing
  // ocspsigning usage* about an answer nobody could ever have trusted.
  // Section 2.3 and RFC 5019 section 2.2.3 name the answer for a responder
  // that is not authoritative: `unauthorized`, unsigned. A request that
  // mixes this authority's certificates with somebody else's still gets
  // `unknown` for the stranger beside a real answer for the rest.
  // ---------------------------------------------------------------------
  if (wanted.length && reported.every(function (one) {
    return one.why === 'another issuer';
  })) {
    log.debug('Leaving answerOcsp(). Nothing asked about is ours.');
    return errorCodes.mark({ ok: true, der: bareResponse(6),
                             status: 'unauthorized' }, 'STS-PKI-0133');
  }

  const basic = new pkijs.BasicOCSPResponse();
  // **byKey, where it was byName** (RFC 6960 section 4.2.2.3, RFC 5019
  // section 2.2.2 SHOULD): the SHA-1 of the responder's public key. A name is
  // not unique across a rebuild — every reissued authority here keeps its
  // subject — and a key hash is.
  basic.tbsResponseData.responderID = new asn1js.OctetString({
    // RFC 6960 section 4.2.2.3's KeyHash is exactly RFC 5280's first
    // key-identifier method: the SHA-1 of the subjectPublicKey BIT STRING.
    valueHex: stsCrypto.sha1Digest('key-identifier', Buffer.from(
      issuerCert.subjectPublicKeyInfo.subjectPublicKey.valueBlock
        .valueHexView))
  });
  basic.tbsResponseData.producedAt = now;
  basic.tbsResponseData.responses = responses;
  // ---------------------------------------------------------------------
  // THE NONCE, ECHOED BACK (RFC 6960 section 4.4.1).
  //
  // A requester that sends one is asking the responder to prove this answer
  // was produced for THIS request rather than replayed from a cache, and the
  // only way to say so is to copy the value into the response. **A responder
  // that drops it turns every answer into a replayable one**, which is the
  // single most useful thing a nonce prevents — and OpenSSL says so out loud
  // (`WARNING: no nonce in response`), which is how this was noticed.
  //
  // It is copied VERBATIM and never generated: a nonce this service invented
  // would match nothing the requester sent and is worse than none at all.
  // A request without one gets a response without one, which is correct.
  // ---------------------------------------------------------------------
  if (nonce) {
    basic.tbsResponseData.responseExtensions = [new pkijs.Extension({
      extnID: '1.3.6.1.5.5.7.48.1.2',
      critical: false,
      extnValue: nonce.extnValue.valueBlock.valueHexView.slice().buffer
    })];
  }
  // THE CA'S OWN CERTIFICATE TRAVELS WITH THE ANSWER, so a client that has the
  // Root and nothing else can verify the signature without a second fetch.
  basic.certs = [issuerCert];
  try {
    await signOcspResponse(basic, tier);
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0067') + 'pki_revocation: an OCSP ' +
                                               'response from the "' + caId +
              '" authority could not be signed: ' + e.message);
    log.debug('Leaving answerOcsp(). The signature failed.');
    return errorCodes.mark({ ok: true, der: bareResponse(2),
                             status: 'internalError' }, 'STS-PKI-0067');
  }
  const response = new pkijs.OCSPResponse();
  response.responseStatus.valueBlock.valueDec = 0;         // successful
  response.responseBytes = new pkijs.ResponseBytes();
  response.responseBytes.responseType = '1.3.6.1.5.5.7.48.1.1';
  response.responseBytes.response = new asn1js.OctetString({
    valueHex: basic.toSchema().toBER(false)
  });
  const der = Buffer.from(/** @type {any} */ (response).toSchema(true)
    .toBER(false));
  log.debug('Leaving answerOcsp(). ' + reported.length + ' answer(s).');
  return { ok: true, der: der, status: 'successful', answers: reported,
           // For `pki/pki_service.ts`'s RFC 5019 section 6.2 cache headers,
           // which are computed from the same instants the response carries.
           thisUpdate: now.toISOString(),
           nextUpdate: wholeSeconds(now.getTime() +
                                    crlLifetimeMs()).toISOString(),
           nonce: !!nonce };
}

// ---------------------------------------------------------------------------
// THE STAPLE: AN OCSP RESPONSE FOR THE CERTIFICATES A LISTENER PRESENTS
// (#2254, ASVS 5.0.0 12.1.4).
//
// **IT IS THE RESPONDER'S OWN ANSWER, ASKED IN PROCESS.** A request is built
// here for the listener's leaves — one CertID each, SHA-1 as RFC 5019 section
// 2.1.1 has every client send and OpenSSL's `OCSP_cert_to_id()` defaults to —
// and handed to `answerOcsp()`, the function `/pki/ocsp/{scope}/{ca}`
// answers with. So the signer, the status, the register it is read from, the
// store catch-up, thisUpdate and nextUpdate are the endpoint's, byte for
// byte the answer a client fetching it would have got, and nothing dials.
//
// **SEVERAL LEAVES, ONE RESPONSE.** node's `OCSPRequest` event names the LAST
// certificate of the secure context whichever one OpenSSL then selects
// (`tls.certificateAlgorithms` = `rsa,ml-dsa-65` serves RSA or ML-DSA per
// client), so the staple carries a SingleResponse for every leaf the caller
// names, and a client finds the one about the certificate it got by CertID
// (RFC 6960 section 4.2.1 allows any number). They must share the issuer:
// one response has one signer.
//
// **AN ISSUER THAT IS NOT ONE OF THIS SERVICE'S AUTHORITIES ANSWERS null** —
// an operator's certificate from an outside CA, which the caller does not
// staple (`tls/ocsp_stapling.ts` argues why it does not fetch one).
// ---------------------------------------------------------------------------
/**
 * Makes the OCSP response a listener staples for its certificates.
 *
 * @param leafPems - the leaf certificates (PEM), all issued by `issuerPem`
 * @param issuerPem - the issuing CA's certificate (PEM or DER)
 * @returns a promise of `answerOcsp()`'s result with `scope` and `ca` added,
 *   or null when no authority of this service is that issuer
 */
async function stapleFor(leafPems, issuerPem) {
  log.debug("Entering stapleFor().");
  const issuer = stsCrypto.parseCertificate(issuerPem);
  const issuerSpki = stsCrypto.exportSpkiDer(issuer.publicKey);
  const authority = authorities(pki.knownScopes()).filter(function (one) {
    if (!one.tier || !one.tier.certificatePem) {
      return false;
    }
    let held = null;
    try {
      held = stsCrypto.parseCertificate(one.tier.certificatePem);
    } catch (e) {
      log.debug("Caught in a callback in stapleFor(): " +
                ((e && e.message) || e));
      return false;
    }
    // THE SAME SUBJECT AND THE SAME KEY, not the same bytes: a CA renewed
    // over its key (#2220) signs with the key the leaf names, and the
    // response is signed by that key whichever certificate is current.
    return held.subject === issuer.subject &&
           stsCrypto.exportSpkiDer(held.publicKey).equals(issuerSpki);
  })[0];
  if (!authority) {
    log.debug("Leaving stapleFor(). Not an issuer of this service.");
    return null;
  }
  const issuerCert = pkijs.Certificate.fromBER(derFromPem(issuer.toString()));
  const nameHash = stsCrypto.ocspCertIdHash('SHA-1',
    issuerCert.subject.toSchema().toBER(false));
  const keyHash = stsCrypto.ocspCertIdHash('SHA-1',
    issuerCert.subjectPublicKeyInfo.subjectPublicKey.valueBlock
      .valueHexView);
  const request = new pkijs.OCSPRequest();
  request.tbsRequest.requestList = (leafPems || []).map(function (pem) {
    const leaf = pkijs.Certificate.fromBER(derFromPem(
      stsCrypto.parseCertificate(pem).toString()));
    return new pkijs.Request({ reqCert: new pkijs.CertID({
      hashAlgorithm: new pkijs.AlgorithmIdentifier({
        algorithmId: '1.3.14.3.2.26', algorithmParams: new asn1js.Null() }),
      issuerNameHash: new asn1js.OctetString({
        valueHex: new Uint8Array(nameHash).buffer }),
      issuerKeyHash: new asn1js.OctetString({
        valueHex: new Uint8Array(keyHash).buffer }),
      serialNumber: leaf.serialNumber
    }) });
  });
  const der = Buffer.from(/** @type {any} */ (request).toSchema(true)
    .toBER(false));
  const made = await answerOcsp(authority.scope, authority.ca, der);
  log.debug("Leaving stapleFor(). " + made.status + ".");
  return Object.assign(made, { scope: authority.scope, ca: authority.ca });
}

// Did this authority issue that serial? The certificate register knows the
// leaves, and `pki.js`'s own tiers know the authorities — so the two are asked
// in turn, which is also why a certificate removed from the register reports
// `unknown` rather than `good`.
// ---------------------------------------------------------------------------
// WHAT ONE AUTHORITY HAS SIGNED, as rows.
//
// **THIS IS THE ONE DEFINITION AND `issuedHere()` IS A PREDICATE OVER IT**,
// which is the whole reason it was pulled out on 2026-09-11. The revoke pane
// needs the LIST — an operator picks a certificate off it — and the OCSP
// responder needs the QUESTION *did I sign this serial*, and those were about
// to become two readings of the same four stores. Two readings is how a
// responder comes to answer `unknown` about a certificate the console is
// happily offering to revoke.
//
// **FIVE SOURCES, AND THE FOUR AFTER THE FIRST ARE WHY IT IS NOT A
// ONE-LINER.** An authority signs AUTHORITIES as well as leaves: an
// Intermediate issued this scope's Issuing CAs and the Root issued every
// scope's Intermediate. Without those two branches a perfectly valid Issuing CA
// reports `unknown` at its own parent's responder — which is the most confusing
// answer available, because the certificate verifies and the responder disowns
// it. The fourth is the object store, where the Certificate Workbench's
// leaves live rather than in the certificate register, and the fifth
// (2026-09-12) is the issued-serial record — see item 5 below.
// ---------------------------------------------------------------------------
/**
 * Lists what one authority has signed: leaves, Issuing CAs, Intermediates,
 * the configuration pane's objects and issued key pairs.
 *
 * The one definition of "issued here"; `issuedHere()` is a predicate over
 * it.
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @returns rows `{ serialHex, subject, notAfter, kind, label, expired }`,
 *   sorted by subject
 */
function issuedList(scopeId, caId) {
  log.debug('Entering issuedList(). scope=' + scopeId + ' ca=' + caId);
  const id = String(caId);
  const scope = owningScope(scopeId, caId);
  const out = [];
  const seen = Object.create(null);
  function add(serialHex, subject, notAfter, kind, label) {
    log.debug("Entering add().");
    const key = normalSerial(serialHex);
    if (!key || key === '0' || seen[key]) {
      log.debug("Leaving add().");
      return;
    }
    seen[key] = true;
    out.push({ serialHex: key, subject: String(subject || ''),
               notAfter: notAfter || '', kind: kind, label: String(label || ''),
               expired: notAfter
                 ? new Date(notAfter).getTime() < Date.now() : false });
    log.debug("Leaving add().");
  }

  // 1. The leaves this use case's Issuing CA certified — the signing keys of
  //    this realm, the TLS server certificates, a remote PEP's listener, a
  //    person's or application's TLS client certificate.
  pki.certificatesFor(scope, id).forEach(function (one) {
    add(one.serialHex, one.subject, one.notAfter, 'leaf',
        one.label || one.slot || '');
  });

  // 2. An Intermediate signed this scope's Issuing CAs.
  const row = rowFor(scope);
  if (id === 'intermediate' && row) {
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      const tier = row.issuing[useCaseId];
      const label = ((pki.useCase(useCaseId) || {}).label || useCaseId) +
                    ' Issuing CA';
      add(tier.serialHex, tier.subject, tier.notAfter, 'issuing-ca', label);
      // AND EACH CERTIFICATE A RENEWAL REPLACED OVER THE SAME KEY (#2220):
      // a client may still hold a chain carrying it, and a responder with
      // no record of the serial would answer `unknown` about it.
      (tier.previous || []).forEach(function (one) {
        add(one.serialHex, one.subject, one.notAfter, 'issuing-ca', label);
      });
    });
  }

  // 3. The Root signed EVERY scope's Intermediate, which is why this one walks
  //    the scopes rather than this row: the Root belongs to no scope.
  if (id === 'root') {
    pki.knownScopes().concat([pki.PROCESS_SCOPE]).forEach(function (one) {
      const held = pki.rawRowFor(one);
      if (held && held.intermediate) {
        const label = (one === pki.PROCESS_SCOPE ? 'process'
                                                 : (one || 'default')) +
                      ' Intermediate CA';
        add(held.intermediate.serialHex, held.intermediate.subject,
            held.intermediate.notAfter, 'intermediate-ca', label);
        // The renewed-away certificates of it too (#2220), as above.
        (held.intermediate.previous || []).forEach(function (old) {
          add(old.serialHex, old.subject, old.notAfter, 'intermediate-ca',
              label);
        });
      }
    });
  }

  // 4. And whatever the Certificate Workbench issued. Those are
  //    in the OBJECT STORE rather than the certificate register, and an
  //    operator who minted one from this authority expects to be able to
  //    revoke it here.
  pki.objects(scope).forEach(function (one) {
    add(one.serialHex, one.subject, one.notAfter, 'object',
        one.label || one.name || '');
  });

  // 5. The RFC 7523 / RFC 7522 signing key pairs issued to applications and
  //    people (2026-09-12) — and, in the same record, the certificates ACME,
  //    EST and SCEP enrolled (`pki.issueEnrolled()`) and the serials a
  //    cluster merge displaced from a slot (`pki_merge.js`). Their
  //    certificates name this authority's CRL and OCSP responder, so a
  //    responder with no record of them would answer `unknown` about a
  //    certificate that sends a relying party here to ask. Guarded, because a
  //    `pki.js` without the accessor has no such records.
  if (typeof pki.issuedKeyPairsFor === 'function') {
    pki.issuedKeyPairsFor(scope, id).forEach(function (one) {
      add(one.serialHex, one.subject, one.notAfter, 'key-pair',
          one.identifier ? (one.subjectKind || 'application') + ' ' +
                           one.identifier + ' (' + (one.purpose || 'jwt') + ')'
                         : '');
    });
  }

  out.sort(function (a, b) {
    return String(a.subject).localeCompare(String(b.subject));
  });
  log.debug('Leaving issuedList(). ' + out.length + ' certificate(s).');
  return out;
}

/**
 * Tells whether one authority signed a serial.
 *
 * @param scopeId - the scope holding the authority
 * @param caId - the authority's CA id
 * @param serialHex - the serial, in any spelling
 * @returns true when the serial is in `issuedList()`
 */
function issuedHere(scopeId, caId, serialHex) {
  log.debug("Entering issuedHere().");
  const wanted = normalSerial(serialHex);
  log.debug("Leaving issuedHere().");
  return issuedList(scopeId, caId).some(function (one) {
    return one.serialHex === wanted;
  });
}


// DECLARED AT REQUIRE TIME (cluster/CLAUDE.md). Both halves of the row: a
// revocation or an issued serial recorded on one node survives another node's
// save of the same authority (the union in `common/pki_merge.js`, applied
// under the row's lock by `keystore.js`), and a CRL number is advanced in the
// shared store so it only goes up across nodes (`agreedCrlNumber()` above).
const capabilities = require('../cluster/cluster_capabilities');
capabilities.provide('pki.revocation-register');
