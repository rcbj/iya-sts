// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_merge.js
//
// ===========================================================================
// ONE CERTIFICATE AUTHORITY ROW, WRITTEN BY SEVERAL NODES AT ONCE
// (2026-09-14, #46 section 1).
//
// Everything `common/pki.js` knows about a scope is ONE sealed row of
// `sts_keys` — `pki:<scope>` holds the Intermediate, the Issuing CAs, every
// certificate they recorded, the RFC 7523 key pairs and enrolled leaves they
// issued, the workbench's objects, and the REVOCATION LIST of each authority.
// Every change to any of it was READ THE ROW, CHANGE IT, WRITE THE WHOLE ROW
// BACK. On one node that is fine, because the in-memory row is the authority
// and the store a mirror of it. On two, it is issue #46's security finding:
// node A revokes a certificate, node B issues an ACME certificate a moment
// later from its copy of the row — which does not have the revocation yet —
// and B's save throws the revocation out of the store for good, while B's
// OCSP responder answers `good` for it.
//
// **THE WRITE IS NOW A THREE-WAY MERGE, DONE UNDER THE ROW'S LOCK**
// (`persistence_postgres.js`'s `mergeKeys()`), and this file is the merge.
// `base` is the row as this process last read or wrote it, `mine` is what it
// wants to write, `theirs` is what the store holds now. Nothing here decrypts,
// encrypts or talks to a store: `keystore.js` holds the key-encryption key and
// hands this module JSON, which is what lets
// `tests/cluster_key_pki_agreement.js` drive every rule below without one.
//
// ---------------------------------------------------------------------------
// WHY A MERGE AND NOT A ROW PER REVOCATION. The obvious alternative was to
// move the revocation list and the issued register out of the row into rows
// of their own. It is the more normal schema and it is the BIGGER change: a
// fourth row family in `sts_keys` (or a new table), a second restore, a second
// replication applier, and every one of the six readers of `row.revoked` and
// `row.issuedKeyPairs` moved off a synchronous map lookup that the OCSP
// responder and `revocation_status.js` sit on. The merge keeps every reader
// exactly where it was and changes ONE function — the write — which is where
// the loss happened. What it costs is that the merge has to know which members
// of the row are which KIND of data, and that is the table below.
//
// ---------------------------------------------------------------------------
// THE RULES, BY KIND OF MEMBER.
//
//   * **A REVOCATION IS NEVER LOST.** `revoked[<ca>]` is a UNION by serial.
//     The one entry a merge may remove is a `certificateHold` that `mine`
//     released (present in `base`, gone from `mine`) or `theirs` released —
//     RFC 5280 makes every other reason permanent, so no writer can have
//     meant to remove one, and a copy that lacks it is merely a stale copy.
//     Two entries for one serial keep the EARLIER date (`pki_revocation.js`'s
//     own idempotence rule: a validator may act on the first moment it was
//     told).
//   * **AN ISSUED SERIAL IS NEVER LOST.** `issuedKeyPairs` is a UNION by
//     serial, less what has expired (RFC 5280 section 3.3 lets a list forget
//     an expired certificate, and the writers already drop them).
//   * **THE CRL NUMBER IN THE REGISTER ONLY GOES UP.** Each writer bumps it by
//     one per change, so two concurrent changes from the same base land at
//     base + both bumps rather than at the larger of two equal numbers.
//   * **A TIER IS FIRST WRITER WINS.** The Root, an Intermediate, an Issuing
//     CA: when `mine` and `theirs` BOTH replaced one since `base`, with
//     different certificates, `theirs` — which committed first — is kept and
//     the member is reported in `lost`. A node that built a Root at the same
//     moment as another must adopt the other's rather than replace it,
//     because the other has already issued Intermediates under it; `pki.js`
//     reads `lost` and says so.
//   * **A RECORDED CERTIFICATE SLOT IS FIRST WRITER WINS TOO**, and the
//     displaced record's SERIAL is kept, in `issuedKeyPairs` — the certificate
//     exists, a relying party may hold it, and an OCSP responder with no record
//     of its serial would answer `unknown` about it.
//   * **A CA KEY IN THE HSM IS NEVER FORGOTTEN UNTIL IT IS DESTROYED**
//     (#2354): `hsmCaKeys` is a union by CKA_ID, an entry dropped only once
//     it records its destruction (`mergeHsmCaKeys()`).
//   * **EVERYTHING ELSE IS A PLAIN THREE-WAY MERGE**: a member only `mine`
//     changed is `mine`'s (a deletion included), one only `theirs` changed is
//     `theirs`'s, and one both changed differently is `theirs`'s.
//
// **WHAT THIS DOES NOT PROTECT, SAID RATHER THAN DISCOVERED.** `base` is the
// row this process last took from the store. An operation that read the row,
// awaited, and saves a copy built from what it read — while another node's
// row was adopted underneath it — looks, to a three-way merge, like a writer
// that deleted the other node's additions. That window existed inside one
// container already (the request pool's PKI channel is last write wins), the
// barrier narrows it to concurrent requests, and the two members where losing
// an addition is a SECURITY fault — the revocation lists and the issued
// register — are unions precisely so that it cannot reach them.
//
// A LEAF (rule 3): it registers no route, requires only bunyan and config, and
// holds no state.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('./config');

const log = bunyan.createLogger({ name: 'pki_merge' });
config.registerLogger(log);

// The members a row may hold that are one CA TIER each, and the map of them.
const TIER_MEMBERS = ['root', 'intermediate', 'sshUserCa', 'sshUserCaPqc'];
const TIER_MAP_MEMBERS = ['issuing'];

// The use case whose displaced certificates stay published (#318).
const PUBLISHED_USE_CASE = 'jose';

// ---------------------------------------------------------------------------
// A CANONICAL SPELLING, for "did this member change". `JSON.stringify` keeps
// insertion order, and the same certificate record built by two code paths —
// parsed from the store, or assembled with `Object.assign` — would compare
// unequal and turn an unchanged member into a conflict.
// ---------------------------------------------------------------------------
/**
 * Returns a canonical JSON spelling of a value, object keys sorted.
 *
 * Two records built by different code paths compare equal through it.
 * `undefined` is spelled `(undefined)`.
 * @param value - the value to spell
 * @returns the canonical string
 */
function canonical(value) {
  log.debug("Entering canonical().");
  if (value === undefined) {
    log.debug("Leaving canonical(). Undefined.");
    return '(undefined)';
  }
  const out = JSON.stringify(value, function (key, one) {
    if (one && typeof one === 'object' && !Array.isArray(one)) {
      const sorted = {};
      Object.keys(one).sort().forEach(function (name) {
        sorted[name] = one[name];
      });
      return sorted;
    }
    return one;
  });
  log.debug("Leaving canonical().");
  return out;
}

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return canonical(a) === canonical(b);
}

// A serial as `pki_revocation.js` compares them — lower case, no separators,
// no leading zeros. A copy of that module's `normalSerial()` rather than a
// require of it, because that module requires `pki.js`, which requires the
// keystore, which requires this: a cycle (rule 2).
/**
 * Normalises a certificate serial: lower case, no separators, no leading
 * zeros.
 *
 * @param text - a serial in any spelling
 * @returns the normalised hex serial, `0` when empty
 */
function normalSerial(text) {
  log.debug("Entering normalSerial().");
  const hex = String(text || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  log.debug("Leaving normalSerial().");
  return hex.replace(/^0+/, '') || '0';
}

// ---------------------------------------------------------------------------
// WHY A RECORDED CERTIFICATE MAY NOT BE CERTIFIED AGAIN (2026-11-16).
//
// Every door that re-mints a slot — `pki.js`'s `recertifyUseCase()` (a
// renewal, a reissue, an import) and `recertifyOrphanedSlots()` (what a merge
// below reports) — issues a NEW certificate, with a new serial, over the key
// the old one was over. Re-minting a REVOKED one therefore undid the
// revocation: the new serial is on no list, so a person's revoked TLS client
// certificate came back valid from the renewed authority, and its holder's
// `keyCompromise` meant nothing after the next rebuild. Re-minting an EXPIRED
// one gave somebody a certificate they had let lapse, which RFC 5280 section
// 3.3 lets the register forget.
//
// **THE ANSWER IS ONE PREDICATE, HERE, BECAUSE BOTH DOORS AND THE MERGE ASK
// IT.** This module is the leaf all three reach. A revocation of ANY reason
// counts, a `certificateHold` included: a hold is lifted by RELEASING it
// (`pki_revocation.release()`), never by a rebuild minting a serial nobody
// put on hold — and once a rebuild has passed it by, the held certificate
// chains to a superseded authority, so releasing it later is releasing a
// certificate that verifies nowhere; its holder issues again. The list asked
// is the one under the record's own use case, which is where `revoke()` puts
// a leaf's serial whatever authority now holds that use case.
//
// A record with no readable `notAfter` is answered as expired: a door that
// cannot tell whether something is still good does not mint it again.
// ---------------------------------------------------------------------------
/**
 * Says why a recorded certificate may not be certified again: revoked on its
 * use case's list (any reason, a hold included), or expired.
 *
 * @param row - the PKI row holding the record and its revocation lists
 * @param record - a certificate record from `row.certs`
 * @param nowMs - optional; the clock in milliseconds
 * @returns '' when it is still good; otherwise `revoked (<reason>)` or
 *   `expired`
 */
function notReMintable(row, record, nowMs) {
  log.debug("Entering notReMintable().");
  if (!record) {
    log.debug("Leaving notReMintable(). No record.");
    return 'absent';
  }
  const lists = (row && row.revoked) || {};
  const list = lists[String(record.useCase || '')] || [];
  const wanted = record.serialHex ? normalSerial(record.serialHex) : '';
  const entry = wanted ? list.filter(function (one) {
    return !!one && normalSerial(one.serialHex) === wanted;
  })[0] : null;
  if (entry) {
    log.debug("Leaving notReMintable(). Revoked.");
    return 'revoked (' + String(entry.reason || 'unspecified') + ')';
  }
  const now = Number(nowMs || Date.now());
  const ends = new Date(record.notAfter).getTime();
  if (!(ends > now)) {
    log.debug("Leaving notReMintable(). Expired.");
    return 'expired';
  }
  log.debug("Leaving notReMintable(). Still good.");
  return '';
}

// The three-way answer for one member, and whether it was a conflict.
function pick(base, mine, theirs) {
  log.debug("Entering pick().");
  if (same(mine, base)) {
    log.debug("Leaving pick(). Only theirs may have changed.");
    return { value: theirs, conflict: false };
  }
  if (same(theirs, base) || same(mine, theirs)) {
    log.debug("Leaving pick(). Only mine changed.");
    return { value: mine, conflict: false };
  }
  log.debug("Leaving pick(). Both changed; theirs committed first.");
  return { value: theirs, conflict: true };
}

// Visits the X.509 authorities of a row: `fn(tier, name)` answers the tier
// to put in its place. The row itself when none changed.
function mapAuthorities(row, fn) {
  log.debug("Entering mapAuthorities().");
  const out = Object.assign({}, row);
  let changed = false;
  ['root', 'intermediate'].forEach(function (name) {
    if (out[name] && typeof out[name] === 'object') {
      const next = fn(out[name], name);
      changed = changed || next !== out[name];
      out[name] = next;
    }
  });
  const issuing = Object.assign({}, out.issuing);
  let moved = false;
  Object.keys(issuing).forEach(function (useCase) {
    if (issuing[useCase] && typeof issuing[useCase] === 'object') {
      const next = fn(issuing[useCase], 'issuing:' + useCase);
      moved = moved || next !== issuing[useCase];
      issuing[useCase] = next;
    }
  });
  if (moved) {
    out.issuing = issuing;
  }
  log.debug("Leaving mapAuthorities().");
  return changed || moved ? out : row;
}

/**
 * A row whose authorities have the private keys it lacks and `held` has. A
 * key is taken only where the row names no value for it at all and both
 * authorities are over the same public key, so a replaced authority never
 * gets the old one's. An act that erased an authority's key on purpose would
 * have to write `''`, a value, and not leave the member out.
 *
 * @param row - the row that may lack keys
 * @param held - the row to take them from, or null
 * @param carry - optional; `(out, from, name)` puts one key on the copy and
 *   answers whether there was one. By default the value is copied
 * @returns `{ row, kept }`: the row, or a copy, and the authorities that
 *   were given a key
 */
function keepTierKeys(row, held, carry) {
  log.debug("Entering keepTierKeys().");
  const kept = [];
  if (!row || !held) {
    log.debug("Leaving keepTierKeys(). Nothing to compare.");
    return { row: row, kept: kept };
  }
  const put = carry || function (out, from, name) {
    if (from[name]) {
      out[name] = from[name];
    }
    return !!from[name];
  };
  const out = mapAuthorities(row, function (tier, name) {
    const from = name.indexOf('issuing:') === 0
      ? (held.issuing || {})[name.slice('issuing:'.length)] : held[name];
    if (!from) {
      return tier;
    }
    let copy = null;
    [['privateKeyPem', 'publicKeyPem'],
     ['altPrivateKeyPem', 'altPublicKeyPem']].forEach(function (pair) {
      if (tier[pair[0]] !== undefined || !tier[pair[1]] ||
          tier[pair[1]] !== from[pair[1]]) {
        return;
      }
      const next = copy || Object.assign({}, tier);
      if (put(next, from, pair[0])) {
        copy = next;
      }
    });
    if (copy) {
      kept.push(name);
    }
    return copy || tier;
  });
  log.debug("Leaving keepTierKeys(). " + kept.length + ".");
  return { row: out, kept: kept };
}

/**
 * The authorities of a row that have a certificate and no private key.
 *
 * @param row - the row, or null
 * @param holds - `(tier)`, whether that tier has its private key
 * @returns their names: `root`, `intermediate` or `issuing:<use case>`
 */
function keylessTiers(row, holds) {
  log.debug("Entering keylessTiers().");
  const out = [];
  mapAuthorities(row || {}, function (tier, name) {
    if (tier.certificatePem && !holds(tier)) {
      out.push(name);
    }
    return tier;
  });
  log.debug("Leaving keylessTiers(). " + out.length + ".");
  return out;
}

// Rest parameters rather than `arguments` (#50): the type checker reads a
// function that names no parameter as taking none.
function keysOf(...objects) {
  log.debug("Entering keysOf().");
  const seen = Object.create(null);
  const out = [];
  objects.forEach(function (object) {
    Object.keys(object || {}).forEach(function (key) {
      if (!seen[key]) {
        seen[key] = true;
        out.push(key);
      }
    });
  });
  log.debug("Leaving keysOf().");
  return out;
}

// A record displaced from a certificate slot, as the issued register keeps
// one: serial, subject, expiry, what it was — never a key.
//
// **AND, FOR A JOSE CERTIFICATE, THE CERTIFICATE ITSELF (#318).** A token
// signed while the slot held it names it by `x5u` — `/pki/chain/{scope}/
// {sha256}.pem`, the leaf's SHA-256 — and stays valid after the slot is
// certified again over the SAME key (the realm's Issuing CA re-issued, a
// chain that no longer reaches the Root). The register already kept the
// serial, so OCSP answered `good` for it (#185); the chain document answered
// 404 (STS-PKI-0162), so a relying party holding a valid token could not
// fetch the chain it names. Keeping `thumbprint`, `certificatePem` and
// `chainPem` lets `jose_certificate_header.js`'s `chainPemFor()` serve it,
// with the chain it was ISSUED with, until it expires — which is when the
// register drops the record anyway. Public material only. Only `jose`: it is
// the one use case an `x5u` names; an XML signature carries its certificate
// in KeyInfo and has no address to keep answering. `trimPublished()` below
// bounds how many keep it.
/**
 * Builds the issued-register record for a certificate displaced from a slot.
 *
 * It carries serial, subject, expiry and what the certificate was, never a
 * key — and, for a JOSE certificate, the certificate and its chain, so the
 * `x5u` address a token names keeps answering until it expires (#318).
 * @param slot - the certificate slot the record was displaced from
 * @param record - the displaced certificate record
 * @returns the issued-register record
 */
function displacedRecord(slot, record) {
  log.debug("Entering displacedRecord().");
  const useCase = record.useCase || String(slot).split(':')[0];
  const out = {
    serialHex: record.serialHex,
    subject: record.subject || '',
    notAfter: record.notAfter || '',
    identifier: String(slot),
    subjectKind: 'displaced',
    purpose: 'displaced:' + String(slot),
    useCase: useCase,
    issuedAt: new Date(Number(record.createdAt) || Date.now()).toISOString()
  };
  if (useCase === PUBLISHED_USE_CASE && record.certificatePem &&
      record.thumbprint) {
    out.thumbprint = String(record.thumbprint).toLowerCase();
    out.certificatePem = record.certificatePem;
    out.chainPem = (record.chainPem || []).slice();
    out.slot = record.slot || String(slot).split(':').slice(1).join(':');
  }
  log.debug("Leaving displacedRecord().");
  return out;
}

// HOW MANY DISPLACED CERTIFICATES OF ONE SLOT GO ON BEING PUBLISHED (#318).
// A slot is certified again over the same key only when its chain changes,
// which is rare in a deployment and frequent in a suite that rebuilds the
// realm's CAs, and every one would otherwise keep a certificate and its chain
// in the row for up to `pki.leafLifetimeDays`. The newest keep their PEMs; an
// older one keeps its serial (OCSP still answers for it) and its `x5u`
// answers 404 again, as every displaced certificate's did before #318.
const CommonProperties = require('./properties');
const PUBLISHED_PER_SLOT = CommonProperties.PUBLISHED_PER_SLOT;

/**
 * Bounds the displaced JOSE certificates an issued register keeps PEMs for:
 * the newest `PUBLISHED_PER_SLOT` of each slot keep them, older records keep
 * only their serial, subject and expiry (#318).
 *
 * @param register - the issued register
 * @returns the register, trimmed (a new array; records are copied when
 *   trimmed, never mutated)
 */
function trimPublished(register) {
  log.debug("Entering trimPublished().");
  const kept = Object.create(null);
  const order = (register || []).map(function (one, i) {
    return { one: one, i: i };
  }).filter(function (x) {
    return x.one && x.one.certificatePem;
  }).sort(function (a, b) {
    return String(b.one.issuedAt || '').localeCompare(
      String(a.one.issuedAt || ''));
  });
  const strip = Object.create(null);
  order.forEach(function (x) {
    const slot = String(x.one.identifier || '');
    kept[slot] = (kept[slot] || 0) + 1;
    if (kept[slot] > PUBLISHED_PER_SLOT) {
      strip[x.i] = true;
    }
  });
  const out = (register || []).map(function (one, i) {
    if (!strip[i]) {
      return one;
    }
    const copy = Object.assign({}, one);
    delete copy.thumbprint;
    delete copy.certificatePem;
    delete copy.chainPem;
    delete copy.slot;
    return copy;
  });
  log.debug("Leaving trimPublished(). " + Object.keys(strip).length +
            " trimmed.");
  return out;
}

// A map of CA tiers or of certificate records, keyed; first writer wins on a
// conflict. `onConflict(key, mineValue)` is told what was not kept.
function mergeKeyed(base, mine, theirs, onConflict) {
  log.debug("Entering mergeKeyed().");
  const b = base || {};
  const m = mine || {};
  const t = theirs || {};
  const out = {};
  keysOf(t, m, b).forEach(function (key) {
    const answer = pick(b[key], m[key], t[key]);
    if (answer.conflict) {
      onConflict(key, m[key]);
    }
    if (answer.value !== undefined) {
      out[key] = answer.value;
    }
  });
  log.debug("Leaving mergeKeyed().");
  return out;
}

// The workbench's objects, an array keyed by `id`, in `theirs`' order with
// `mine`'s additions after.
function mergeObjects(base, mine, theirs) {
  log.debug("Entering mergeObjects().");
  function byId(list) {
    log.debug("Entering byId().");
    const out = {};
    (list || []).forEach(function (one) {
      if (one && one.id !== undefined) {
        out[String(one.id)] = one;
      }
    });
    log.debug("Leaving byId().");
    return out;
  }
  const merged = mergeKeyed(byId(base), byId(mine), byId(theirs),
                            function () {});
  const order = keysOf(byId(theirs), byId(mine));
  log.debug("Leaving mergeObjects().");
  return order.filter(function (id) {
    return merged[id] !== undefined;
  }).map(function (id) {
    return merged[id];
  });
}

// ---------------------------------------------------------------------------
// THE REGISTER OF CA KEYS IN THE HSM (#2354; `pki.js`, *A superseded CA key
// in the HSM is destroyed after a grace period*), the service row's
// `hsmCaKeys`, keyed by CKA_ID. **A KEY THE REGISTER KNOWS IS NEVER
// FORGOTTEN UNTIL IT IS DESTROYED**: an entry one side lacks is a stale copy
// or a rolled-back row, not a decision, unless the side that has it says it
// was destroyed — which is the one removal the register makes (it forgets
// destroyed keys after a while). Losing an entry would leave a key in the
// token for ever; keeping one too long costs nothing. Two copies of one
// entry are combined: the later `notAfter` and `currentAt`, the earlier
// `seenAt` and `destroyedAt`, and the job's notes (`supersededAt`,
// `failures`, `lastError`) from the copy it checked last.
// ---------------------------------------------------------------------------
function laterOf(a, b) {
  log.debug("Entering laterOf().");
  const ta = a ? new Date(a).getTime() : NaN;
  const tb = b ? new Date(b).getTime() : NaN;
  let out = a;
  if (!isFinite(ta)) {
    out = isFinite(tb) ? b : (a || b || '');
  } else if (isFinite(tb) && tb > ta) {
    out = b;
  }
  log.debug("Leaving laterOf().");
  return out;
}

function earlierStamp(a, b) {
  log.debug("Entering earlierStamp().");
  const na = Number(a) || 0;
  const nb = Number(b) || 0;
  const out = (!na || !nb) ? (na || nb) : Math.min(na, nb);
  log.debug("Leaving earlierStamp().");
  return out;
}

function combineHsmCaKey(mine, theirs) {
  log.debug("Entering combineHsmCaKey().");
  const notes = (Number(mine.checkedAt) || 0) > (Number(theirs.checkedAt) ||
                                                 0) ? mine : theirs;
  const out = Object.assign({}, mine, theirs, {
    notAfter: laterOf(mine.notAfter, theirs.notAfter),
    currentAt: Math.max(Number(mine.currentAt) || 0,
                        Number(theirs.currentAt) || 0),
    checkedAt: Math.max(Number(mine.checkedAt) || 0,
                        Number(theirs.checkedAt) || 0),
    seenAt: earlierStamp(mine.seenAt, theirs.seenAt),
    destroyedAt: earlierStamp(mine.destroyedAt, theirs.destroyedAt),
    supersededAt: Number(notes.supersededAt) || 0,
    failures: Number(notes.failures) || 0,
    lastError: String(notes.lastError || '')
  });
  log.debug("Leaving combineHsmCaKey().");
  return out;
}

function mergeHsmCaKeys(base, mine, theirs) {
  log.debug("Entering mergeHsmCaKeys().");
  const b = base || {};
  const m = mine || {};
  const t = theirs || {};
  const out = {};
  keysOf(t, m, b).forEach(function (id) {
    const ours = m[id];
    const other = t[id];
    if (ours && other) {
      out[id] = same(ours, other) ? other : combineHsmCaKey(ours, other);
      return;
    }
    const kept = ours || other;
    if (!kept) {
      return;
    }
    // One side lacks it. A removal counts only where the copy that still
    // has it was already destroyed and the other side had seen it.
    if (b[id] && Number(kept.destroyedAt) > 0) {
      return;
    }
    out[id] = kept;
  });
  log.debug("Leaving mergeHsmCaKeys(). " + Object.keys(out).length + ".");
  return out;
}

// THE ISSUED REGISTER: a union by serial, less what has expired.
function mergeIssued(mine, theirs, extra, nowMs) {
  log.debug("Entering mergeIssued().");
  const seen = Object.create(null);
  const out = [];
  [theirs || [], mine || [], extra || []].forEach(function (list) {
    list.forEach(function (one) {
      if (!one || !one.serialHex) {
        return;
      }
      const key = normalSerial(one.serialHex) + '/' + String(one.useCase || '');
      if (seen[key] !== undefined) {
        // The copy that still carries the certificate wins (#318): a writer
        // that trimmed it, or built the record before #318, must not take
        // the published chain away from the one that kept it.
        if (one.certificatePem && !out[seen[key]].certificatePem) {
          out[seen[key]] = one;
        }
        return;
      }
      if (one.notAfter && new Date(one.notAfter).getTime() <= nowMs) {
        return;
      }
      seen[key] = out.length;
      out.push(one);
    });
  });
  log.debug("Leaving mergeIssued(). " + out.length + " record(s).");
  return trimPublished(out);
}

// THE SSH USER-CA REGISTER: a union by serial, less expired certificates.
// Revocation is monotonic; when either copy has a revocation time it survives.
function mergeSshIssued(base, mine, theirs, nowMs) {
  log.debug("Entering mergeSshIssued().");
  const seen = Object.create(null);
  const out = [];
  [theirs || [], mine || [], base || []].forEach(function (list) {
    list.forEach(function (one) {
      if (!one || !one.serialHex) {
        return;
      }
      if (one.notAfter && new Date(one.notAfter).getTime() <= nowMs) {
        return;
      }
      const serial = normalSerial(one.serialHex);
      if (seen[serial] === undefined) {
        seen[serial] = out.length;
        out.push(one);
        return;
      }
      const index = seen[serial];
      const held = out[index];
      const dates = [held.revokedAt, one.revokedAt].filter(function (date) {
        return !!date;
      }).sort();
      const merged = Object.assign({}, one, held);
      if (dates.length) {
        merged.revokedAt = dates[0];
      } else {
        delete merged.revokedAt;
      }
      out[index] = merged;
    });
  });
  log.debug("Leaving mergeSshIssued(). " + out.length + " record(s).");
  return out;
}

// ONE AUTHORITY'S REVOCATION LIST: a union, less a hold one side released.
function mergeRevokedList(base, mine, theirs) {
  log.debug("Entering mergeRevokedList().");
  function bySerial(list) {
    log.debug("Entering bySerial().");
    const out = {};
    (list || []).forEach(function (one) {
      if (one && one.serialHex) {
        out[normalSerial(one.serialHex)] = one;
      }
    });
    log.debug("Leaving bySerial().");
    return out;
  }
  const b = bySerial(base);
  const m = bySerial(mine);
  const t = bySerial(theirs);
  const out = [];
  keysOf(t, m, b).forEach(function (serial) {
    const inBase = b[serial];
    const inMine = m[serial];
    const inTheirs = t[serial];
    const hold = inBase && inBase.reason === 'certificateHold';
    // A RELEASE: the hold was in the base, and one side took it out while
    // the other left it exactly as it was.
    if (hold && !inMine && (!inTheirs || same(inTheirs, inBase))) {
      return;
    }
    if (hold && !inTheirs && same(inMine, inBase)) {
      return;
    }
    const candidates = [inTheirs, inMine, inBase].filter(Boolean);
    if (!candidates.length) {
      return;
    }
    // THE EARLIER DATE WINS between two entries for one serial.
    candidates.sort(function (x, y) {
      return new Date(x.revokedAt).getTime() - new Date(y.revokedAt).getTime();
    });
    const chosen = inTheirs && inMine && !same(inTheirs, inMine)
      ? candidates[0]
      : (inTheirs || inMine || inBase);
    // THE MARK NAMING THE KEY THAT ROTATES SURVIVES WHICHEVER DATE WINS
    // (#1392's review). It is added to an entry after the revocation, on
    // one node, so the other node's copy of the same entry lacks it — and
    // that copy can carry the earlier date (two clocks). Taken only on a
    // tie, the mark was lost to the earlier unmarked copy, and the key it
    // names would have been certified again.
    const marked = candidates.filter(function (one) {
      return !!one.rotates;
    })[0];
    out.push(marked && !chosen.rotates
      ? Object.assign({}, chosen, { rotates: marked.rotates })
      : chosen);
  });
  log.debug("Leaving mergeRevokedList(). " + out.length + " entry(ies).");
  return out;
}

function mergeRevoked(base, mine, theirs) {
  log.debug("Entering mergeRevoked().");
  const out = {};
  const b = base || {};
  const m = mine || {};
  const t = theirs || {};
  keysOf(t, m, b).forEach(function (caId) {
    const list = mergeRevokedList(b[caId], m[caId], t[caId]);
    if (list.length || m[caId] || t[caId]) {
      out[caId] = list;
    }
  });
  log.debug("Leaving mergeRevoked().");
  return out;
}

function mergeCrlNumbers(base, mine, theirs) {
  log.debug("Entering mergeCrlNumbers().");
  const out = {};
  const b = base || {};
  const m = mine || {};
  const t = theirs || {};
  keysOf(t, m, b).forEach(function (caId) {
    const was = Number(b[caId]) || 0;
    const mineNow = Number(m[caId]) || 0;
    const theirsNow = Number(t[caId]) || 0;
    out[caId] = (mineNow > was && theirsNow > was)
      ? theirsNow + (mineNow - was)
      : Math.max(mineNow, theirsNow, was);
  });
  log.debug("Leaving mergeCrlNumbers().");
  return out;
}

function mergeCount(base, mine, theirs) {
  log.debug("Entering mergeCount().");
  const was = Number(base) || 0;
  const m = Number(mine) || 0;
  const t = Number(theirs) || 0;
  if (same(mine, base)) {
    log.debug("Leaving mergeCount().");
    return theirs;
  }
  if (same(theirs, base)) {
    log.debug("Leaving mergeCount().");
    return mine;
  }
  // A rebuild RESETS the count (`buildScopeNow()`), and a reset is not an
  // increment to add.
  log.debug("Leaving mergeCount().");
  return (m < was || t < was) ? Math.min(m, t) : t + (m - was);
}


// ---------------------------------------------------------------------------
// A CERTIFICATE THIS ROW PUBLISHES MAY NOT BE ON ITS OWN CRL (2026-09-22).
//
// The two rules above are each right and they can contradict one another: a
// TIER is first writer wins, and a REVOCATION is never lost. So a node that
// rebuilt a branch — superseding the Intermediate it replaced — and then did
// NOT get its new tier into the row leaves the union carrying a revocation of
// the certificate the row still publishes. `sts_pki_distribution_points`
// found exactly that in `cluster` mode: *lists CN=sts Intermediate CA … as
// REVOKED, and this service is publishing that certificate right now*.
//
// **THE INVARIANT IS THE NARROW ONE AND IT IS NOT A THIRD POLICY**: whatever
// the row publishes as a live tier is not revoked BY THIS ROW. Nothing else
// is touched — a revocation of anything that is not a live tier is permanent,
// as RFC 5280 requires, and the tier that won is untouched.
//
// It answers WHAT IT DROPPED rather than doing it quietly, because the drop is
// evidence of the lost write above it: `pki.js` logs it, so the race stays
// visible instead of being tidied away.
// ---------------------------------------------------------------------------
function liveTierSerials(row) {
  log.debug("Entering liveTierSerials().");
  const out = {};
  function note(tier) {
    log.debug("Entering note().");
    if (tier && tier.serialHex) {
      out[normalSerial(tier.serialHex)] = true;
    }
    log.debug("Leaving note().");
  }
  TIER_MEMBERS.forEach(function (member) {
    note(row[member]);
  });
  TIER_MAP_MEMBERS.forEach(function (member) {
    const held = row[member] || {};
    Object.keys(held).forEach(function (key) {
      note(held[key]);
    });
  });
  log.debug("Leaving liveTierSerials(). " + Object.keys(out).length +
            " live tier(s).");
  return out;
}

/**
 * Removes from a row's revocation lists every revocation of a tier the row
 * publishes as live.
 *
 * Mutates `row.revoked` in place and reports what it dropped, because the
 * drop is evidence of a lost write that the caller logs.
 * @param row - the PKI row, modified in place
 * @returns the dropped entries, each `{ ca, serialHex, reason }`
 */
function liveAgain(row) {
  log.debug("Entering liveAgain().");
  const live = liveTierSerials(row);
  const dropped = [];
  const lists = row.revoked || {};
  Object.keys(lists).forEach(function (ca) {
    const kept = (lists[ca] || []).filter(function (one) {
      if (one && one.serialHex && live[normalSerial(one.serialHex)]) {
        dropped.push({ ca: ca, serialHex: one.serialHex,
                       reason: String((one && one.reason) || '') });
        return false;
      }
      return true;
    });
    lists[ca] = kept;
  });
  log.debug("Leaving liveAgain(). " + dropped.length + " dropped.");
  return dropped;
}
// ---------------------------------------------------------------------------
// THE LIVE TIERS OF `row` THAT `lists` CALL SUPERSEDED (2026-09-24). A
// supersession is what a rebuild writes when it replaces a tier, it is
// permanent (RFC 5280 section 5.3.1: only `certificateHold` is undone), and
// so a row publishing a tier some other row supersedes is a copy made BEFORE
// that rebuild. `keystore.js`'s adoptPki() refuses such a copy arriving over
// the request pool's channel. `lists` is one or more `revoked` members.
// Answers the serials, normalised.
// ---------------------------------------------------------------------------
/**
 * Finds the live tiers of a row that the given revocation lists mark
 * `superseded`.
 *
 * Such a row is a copy made before a rebuild; `keystore.js` refuses it.
 * @param row - the PKI row
 * @param lists - one or more `revoked` members to look in
 * @returns the normalised serials found
 */
function supersededLiveTiers(row, lists) {
  log.debug("Entering supersededLiveTiers().");
  const live = liveTierSerials(row || {});
  const found = [];
  (lists || []).forEach(function (revoked) {
    Object.keys(revoked || {}).forEach(function (ca) {
      (revoked[ca] || []).forEach(function (one) {
        const serial = one && one.serialHex ? normalSerial(one.serialHex) : '';
        if (serial && live[serial] && String(one.reason) === 'superseded' &&
            found.indexOf(serial) < 0) {
          found.push(serial);
        }
      });
    });
  });
  log.debug("Leaving supersededLiveTiers(). " + found.length + " found.");
  return found;
}

// ---------------------------------------------------------------------------
// THE CERTIFICATE SLOTS OF `row` THAT ITS OWN ISSUING CAs DID NOT SIGN
// (2026-09-24). The other half of the tier rule above, and the half a
// three-way merge cannot see: a TIER and the CERTIFICATES under it are
// different members, so a write that replaced a realm's Issuing CAs and a
// write that certified a key from the ones it replaced each win the member
// only they changed — and the row publishes a certificate from an authority
// it no longer holds, which nothing publishes either.
// `sts_pki_distribution_points` found it in `cluster` mode: *CN=XML signing
// (RS256) … with no authority found*, from a realm whose keys one worker
// certified from its first branch while another worker's `POST …/pki/build`
// rebuilt it. The rebuild's re-mint only re-issues what ITS copy recorded, and
// the slot the other worker wrote reached the row through this merge.
//
// **REPORTED, NOT DROPPED**: a slot the row lacks falls back to the key's
// self-signed certificate, which is a worse thing to publish than one a
// re-issue is about to replace. `keystore.js` hands the list to `pki.js`,
// which certifies each slot's key again from the live Issuing CA. The test is
// `certifyStandbyKeys()`'s: the first certificate of a record's chain is the
// Issuing CA that signed it. A record with no chain (none is written without
// one) and a use case the row holds no Issuing CA for are left alone.
//
// **NOR IS A REVOKED OR EXPIRED SLOT AN ORPHAN (2026-11-16)**: certifying it
// again would undo its revocation (`notReMintable()`). It stays as it is,
// under the authority that signed it, on that use case's list.
// ---------------------------------------------------------------------------
/**
 * Lists the certificate slots of a row whose certificate was not signed by
 * the row's own Issuing CA for that use case.
 *
 * Reported, not dropped: the caller certifies each slot's key again.
 * Pinned signers with an operator-supplied chain are never listed, and
 * neither is a revoked or expired record (`notReMintable()`).
 * @param row - the PKI row
 * @param nowMs - optional; the clock in milliseconds
 * @returns the slot names
 */
function orphanedSlots(row, nowMs) {
  log.debug("Entering orphanedSlots().");
  const certs = (row && row.certs) || {};
  const issuing = (row && row.issuing) || {};
  const out = Object.keys(certs).filter(function (slot) {
    const record = certs[slot];
    // A pinned signer's operator-supplied chain is not this service's, and
    // is not an orphan for being signed by somebody else (#263).
    if (record && record.pinnedSigner &&
        record.pinnedSigner.operatorCertificate) {
      return false;
    }
    if (notReMintable(row, record, nowMs)) {
      return false;
    }
    const ca = record && issuing[record.useCase];
    const signer = record && Array.isArray(record.chainPem)
      ? record.chainPem[0] : '';
    return !!(ca && ca.certificatePem && signer &&
              signer !== ca.certificatePem);
  });
  log.debug("Leaving orphanedSlots(). " + out.length + " found.");
  return out;
}

// ---------------------------------------------------------------------------
// THE MERGE. Returns `{ row, lost, displaced, published, orphaned }`: the row
// to write, the tier members `mine` changed and did not get (`root`,
// `intermediate`, `issuing.<use case>`, `certs.<slot>`), how many displaced
// certificate records were kept in the issued register, the revocations of a
// live tier dropped, and the certificate slots the row's own Issuing CAs did
// not sign (`orphanedSlots()`).
// ---------------------------------------------------------------------------
/**
 * Merges three copies of a PKI row: a revocation or issued serial is never
 * lost, tiers and certificate slots are first writer wins, and everything
 * else is a plain three-way merge.
 *
 * @param base - the row as this process last read or wrote it
 * @param mine - the row this process wants to write
 * @param theirs - the row the store holds now
 * @param options - optional; `now` overrides the clock in milliseconds
 * @returns `{ row, lost, displaced, published, orphaned }`: the row to write,
 *   the tier members lost, the count of displaced records kept, the
 *   revocations of live tiers dropped and the orphaned slots
 */
function merge(base, mine, theirs, options) {
  log.debug("Entering merge().");
  const b = base || {};
  const m = mine || {};
  const t = theirs || {};
  const nowMs = Number((options && options.now) || Date.now());
  const lost = [];
  const displaced = [];
  const row = {};
  keysOf(t, m, b).forEach(function (member) {
    if (member === 'tiers') {
      // Composed on the way out by `pki.js` and never stored.
      return;
    }
    if (member === 'revoked') {
      row.revoked = mergeRevoked(b.revoked, m.revoked, t.revoked);
      return;
    }
    if (member === 'crlNumbers') {
      row.crlNumbers = mergeCrlNumbers(b.crlNumbers, m.crlNumbers,
                                       t.crlNumbers);
      return;
    }
    if (member === 'issuedKeyPairs') {
      // Filled after `certs`, which may add displaced serials to it.
      return;
    }
    if (member === 'sshIssued') {
      return;
    }
    if (member === 'objects') {
      row.objects = mergeObjects(b.objects, m.objects, t.objects);
      return;
    }
    if (member === 'hsmCaKeys') {
      row.hsmCaKeys = mergeHsmCaKeys(b.hsmCaKeys, m.hsmCaKeys, t.hsmCaKeys);
      return;
    }
    if (member === 'issuedCount') {
      const count = mergeCount(b.issuedCount, m.issuedCount, t.issuedCount);
      if (count !== undefined) {
        row.issuedCount = count;
      }
      return;
    }
    if (member === 'certs') {
      const certs = mergeKeyed(b.certs, m.certs, t.certs,
                               function (slot, was) {
                                 lost.push('certs.' + slot);
                                 if (was && was.serialHex) {
                                   displaced.push(displacedRecord(slot, was));
                                 }
                               });
      if (m.certs !== undefined || t.certs !== undefined) {
        row.certs = certs;
      }
      return;
    }
    if (TIER_MAP_MEMBERS.indexOf(member) >= 0) {
      const merged = mergeKeyed(b[member], m[member], t[member],
                                function (key) {
                                  lost.push(member + '.' + key);
                                });
      if (m[member] !== undefined || t[member] !== undefined) {
        row[member] = merged;
      }
      return;
    }
    const answer = pick(b[member], m[member], t[member]);
    if (answer.conflict && TIER_MEMBERS.indexOf(member) >= 0) {
      lost.push(member);
    }
    if (answer.value !== undefined) {
      row[member] = answer.value;
    }
  });
  if (m.issuedKeyPairs || t.issuedKeyPairs || displaced.length) {
    row.issuedKeyPairs = mergeIssued(m.issuedKeyPairs, t.issuedKeyPairs,
                                     displaced, nowMs);
  }
  if (m.sshIssued || t.sshIssued || b.sshIssued) {
    row.sshIssued = mergeSshIssued(b.sshIssued, m.sshIssued, t.sshIssued,
                                   nowMs);
  }
  const published = liveAgain(row);
  const orphaned = orphanedSlots(row, nowMs);
  log.debug("Leaving merge(). " + lost.length + " member(s) lost, " +
            displaced.length + " displaced, " + published.length +
            " revocation(s) of a live tier dropped, " + orphaned.length +
            " orphaned slot(s).");
  return { row: row, lost: lost, displaced: displaced.length,
           published: published, orphaned: orphaned };
}

/**
 * The three-way merge of one certificate authority row written by several
 * nodes at once.
 *
 * Used under the row's lock by the postgres store's `mergeKeys()`. A leaf:
 * it decrypts nothing, talks to no store and holds no state.
 * @namespace
 */
module.exports = {
  keepTierKeys: keepTierKeys,
  keylessTiers: keylessTiers,
  merge: merge,
  // The invariant on its own, for `keystore.js`: a row is sealed through one
  // path when nobody else has written it and through `merge()` when somebody
  // has, and a certificate the row publishes may not be on its own CRL
  // either way. See liveAgain()'s own block.
  dropRevocationsOfLiveTiers: liveAgain,
  supersededLiveTiers: supersededLiveTiers,
  orphanedSlots: orphanedSlots,
  // Whether a recorded certificate may be certified again, for `pki.js`'s
  // two re-mint doors: one predicate for them and the merge (2026-11-16).
  notReMintable: notReMintable,
  // The register of CA keys in the HSM's own rule (#2354), on its own for
  // a test.
  mergeHsmCaKeys: mergeHsmCaKeys,
  canonical: canonical,
  normalSerial: normalSerial,
  // The issued-register record for a certificate a slot no longer holds, for
  // `pki.js`'s `certify()` (#185): one shape for both callers.
  displacedRecord: displacedRecord,
  // The bound on how many of them stay published (#318), for the same two
  // writers.
  trimPublished: trimPublished,
  PUBLISHED_PER_SLOT: PUBLISHED_PER_SLOT
};
