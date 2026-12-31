// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/directory_merge.js
//
// ===========================================================================
// TWO NODES WRITING ONE DIRECTORY ENTRY, AND WHAT SURVIVES (2026-09-14, #46
// section 3).
//
// `sts_ldap_entries.attrs` is a whole row. Until this file the flush wrote
// `ON CONFLICT DO UPDATE SET attrs = EXCLUDED.attrs`, so of two nodes that each
// added a member to one group the one that committed second wrote its copy —
// the group as it knew it plus ITS member — over the other's. Nothing failed;
// one member was simply not in the group any more, on every node. Two adds of
// one DN replaced each other the same way, password hash included.
//
// **A THREE-WAY MERGE, BECAUSE THE FLUSH ALREADY HOLDS ALL THREE SIDES.**
//
//   * BASE   — `persistence.js`'s shadow: the entry as this process last wrote
//              it or last applied it from the store. It is what the change was
//              made AGAINST.
//   * MINE   — the live entry, which is what the change produced.
//   * THEIRS — the row in the store, read under `SELECT … FOR UPDATE` inside
//              the flush's own transaction, so nothing can move it before the
//              merged value is written.
//
// An attribute only one side changed takes that side. An attribute both changed
// is merged by VALUE where the attribute is a list (a group's `member`, an
// entry's `objectClass`, the security keys) — theirs, minus what mine removed,
// plus what mine added — and otherwise MINE wins, because a password, an
// authenticator secret or a registration document that came out as the union
// of two writes would be two credentials or no document.
//
// **WHICH ATTRIBUTE IS A LIST IS A TABLE PLUS ONE RULE.** This directory is
// schemaless and holds every value as an array, so the array cannot say. So:
// `SINGLE` is always whole-valued (the credentials, the timestamps); `MULTI` is
// always merged by value (the attributes this service itself appends to); and
// anything else is merged by value if ANY of the three sides holds more than
// one value — which is what a list looks like — and whole-valued otherwise. The
// rule alone would get a group with no members wrong (every side holds at most
// one value), which is why `member` is in the table.
//
// **`entryUUID` DECIDES WHETHER TWO WRITES ARE ONE ENTRY.** It is assigned by
// the add and carried through every overwrite (`ldap/ldap_server.js`), so:
//
//   * an add whose DN the store already holds under a DIFFERENT entryUUID is a
//     second entry colliding with the first, and the FIRST COMMITTED WINS —
//     this process's copy is replaced by the stored one (`STS-STORE-0052`). A
//     merge would give the loser's password to the winner's person.
//   * the same entryUUID with no base (a seeded entry, whose value is a name-
//     based UUID every node computes alike, or a retry of this process's own
//     write) is one entry and is merged against an EMPTY base, which unions
//     lists and takes mine for a conflicting single value.
//   * a row GONE from the store that this process had seen was deleted by
//     another node, and the delete wins (`STS-STORE-0053`) — unless mine
//     carries a different entryUUID than the base, which is this process
//     deleting and re-creating the DN inside one flush.
//
// A LIBRARY with no requires (rule 3): the postgres driver calls it inside the
// transaction and `persistence.js` calls it again for a write that raced the
// flush, and `tests/cluster_lww_stores.js` calls it with nothing else loaded.
// ===========================================================================

// Always whole-valued: a credential, or a value whose meaning is the pair it
// forms with another whole-valued attribute (a password and its history).
/**
 * The attribute names that are always whole-valued in a merge.
 *
 * A credential, or a value whose meaning is the pair it forms with another
 * whole-valued attribute; when both sides changed one, mine wins.
 */
const SINGLE = ['userpassword', 'pwdhistory', 'pwdchangedtime',
                'ststotpcredential', 'stsbackupcodes', 'stsactivationtoken',
                // #1955 P4: a person's HOTP credential, one JSON value.
                'stshotpcredential',
                // #1955 P5: a person's YubiKey OTP credential, one JSON value.
                'stsyubiotpcredential',
                'stsactivationexpires', 'appregistrationjson',
                'stsapppassword', 'stsidaverification',
                'stsselfissuedsubject', 'stspublisheddid',
                'stsdevicesecrethash',
                'stsdevicesession', 'stscibausercode',
                // A device's records of its last compliance and status
                // change, and its enrolment (#164): each one JSON value.
                'stsdevicecompliancechange', 'stsdevicestatuschange',
                'stsdeviceenrolment', 'stsdeviceriskchange',
                // The OpenID Federation register (#132): a record and a key
                // table are each one JSON value, written whole.
                'stsoidfedkind', 'stsoidfedentityid', 'stsoidfeddata',
                'stsoidfedkeys'];

// Always merged by value: lists this service appends to itself.
/**
 * The attribute names that are always merged by value.
 *
 * Lists this service appends to itself, such as a group's `member`: theirs,
 * minus what mine removed, plus what mine added.
 */
const MULTI = ['member', 'uniquemember',
               // The entryUUIDs of the creations that lost to this one: two
               // processes that each lost add one at once (#3327).
               'stsentryuuidalias',
               // The back-links (#1622): each is written by whichever node
               // changed a membership, so two nodes adding one entry to two
               // groups at once must leave both.
               'memberof', 'stsmemberofrole',
               'objectclass',
               'description', 'oauthconsent', 'oauthconsentapplied',
               'stswebauthncredential',
               // The Android marker (#615), derived from the keys above on
               // every write of them: merged as they are, so a key two
               // nodes registered at once is marked on both counts.
               'stsandroidattestedcredential',
               'x509subject', 'didsubject', 'spiffesubject', 'authnmethod',
               'federationattribute', 'federationissuer',
               'federationrelationship', 'federationlink',
               // A device's keys and their thumbprint index (#164): a key's
               // value never changes once written, so two nodes adding
               // different keys at once must both survive.
               'stsdevicekey', 'stsdevicekeythumbprint',
               'stsdevicecredentialid',
               // And each Android-attested key's id (#615), derived as the
               // credential ids are.
               'stsdeviceandroidkey',
               // A service account's owners (#600): two nodes adding
               // different owners at once must both survive.
               'stsserviceaccountowner',
               // A subordinate's OpenID Federation event history (#137):
               // appended by whichever node records an event, so two
               // appends at once must both survive.
               'stsoidfedevent',
               // An agent's operators and capabilities (#3028): two people
               // naming one more each at once must both be kept, from an
               // empty list too.
               'stsagentoperator', 'stsagentcapability',
               // And the hosts an agent names (#3695): one added at one node
               // and another removed at another must both be kept.
               'stsagenthost'];

// A HOT PATH, AND EVERY FUNCTION IN THIS FILE IS ON IT: `same()`, `uuidOf()`,
// `countOf()`, `listOf()`, `mergeValues()`, `mergeAttributes()`, the agent's
// ten helpers, `mergeEntry()`, the guard's six and `canonicalJson()`
// run once per attribute, or once per entry, of every row a flush writes. So
// no Entering/Leaving pair in any of them, for the reason `usernameKeysOf()`
// in ldap_server.js gives — at `debug` the pairs would be several lines per
// attribute of every entry a bulk load writes, and would drown the log.
function same(a, b) {
  return JSON.stringify(a === undefined ? null : a) ===
         JSON.stringify(b === undefined ? null : b);
}

function uuidOf(entry) {
  const value = entry && entry.attributes &&
                (entry.attributes.entryuuid || [])[0];
  return value ? String(value).toLowerCase() : '';
}

// Whether a delete is of one entry only and the row now at its DN is another:
// the undo of a create names the entry it made (`onlyUuid`, #1590), and an
// entry another node made there since is not its to remove.
function deleteMisses(row, theirs) {
  return !!(row.onlyUuid && theirs && uuidOf(theirs) !== row.onlyUuid);
}

function countOf(values) {
  return Array.isArray(values) ? values.length : (values === undefined ? 0 : 1);
}

function listOf(values) {
  if (values === undefined || values === null) {
    return [];
  }
  return Array.isArray(values) ? values.slice(0) : [values];
}

// THEIRS, MINUS WHAT MINE REMOVED FROM BASE, PLUS WHAT MINE ADDED TO IT — in
// theirs' order with mine's additions after, so two nodes merging the same
// pair produce the same array. Undefined when nothing is left, which the
// caller reads as "the attribute is gone".
/**
 * Merges one list-valued attribute three ways.
 *
 * Theirs, minus what mine removed from base, plus what mine added to it, in
 * theirs' order with mine's additions after, so that two nodes merging the
 * same pair produce the same array.
 * @param base - the attribute's values as this process last knew them
 * @param mine - the live values this process's change produced
 * @param theirs - the values currently in the store
 * @returns the merged values as strings, or undefined when none are left
 * (which the caller reads as the attribute being gone)
 */
function mergeValues(base, mine, theirs) {
  const b = listOf(base).map(String);
  const m = listOf(mine).map(String);
  const removed = b.filter(function (v) { return m.indexOf(v) < 0; });
  const added = m.filter(function (v) { return b.indexOf(v) < 0; });
  const out = listOf(theirs).map(String).filter(function (v) {
    return removed.indexOf(v) < 0;
  });
  added.forEach(function (v) {
    if (out.indexOf(v) < 0) {
      out.push(v);
    }
  });
  return out.length ? out : undefined;
}

// Whether an attribute is merged by VALUE, which of its three sides the rule
// in the header reads included. Hot path, as the rest of this file.
function byValue(name, b, m, t) {
  return SINGLE.indexOf(name) < 0 &&
    (MULTI.indexOf(name) >= 0 || countOf(b) > 1 || countOf(m) > 1 ||
     countOf(t) > 1);
}

// Whether another process REVOKED a delegation this one changed at the same
// time (#3028). A revoke is not undone, so a suspend or a resume that lost
// the race takes the stored status, and the history that says who revoked
// it, instead of making the relationship live again. Hot path, as above.
const DELEGATION_STATUS = 'stsdelegationstatus';
const DELEGATION_END = [DELEGATION_STATUS, 'stsdelegationhistory'];

function revokedElsewhere(name, m, t) {
  return DELEGATION_END.indexOf(name) >= 0 &&
    listOf(t[DELEGATION_STATUS])[0] === 'revoked' &&
    listOf(m[DELEGATION_STATUS])[0] !== 'revoked';
}

// ---------------------------------------------------------------------------
// AN AGENT TWO PROCESSES CHANGED AT ONCE (#3028).
//
// An agent's lifecycle is an attribute beside the record of the act that set
// it, and its credentials and attestations are ONE JSON value. By the rule
// above the later flush kept its whole copy of each: a resume undid a suspend
// it never saw, and of two credentials recorded at once one was gone, with
// the digest that says an attestation was already used. Both answered 200.
//
//   * THE LIFECYCLE AND ITS RECORD MOVE TOGETHER. Where both processes acted,
//     the more severe act stands, whichever was committed first: the answer
//     is as if it had been the second. Suspending a suspended agent is an act
//     too, so it is read from the record and not only from the state. One
//     act alone always stands, so an agent is still resumed.
//   * EVERY CREDENTIAL AND ATTESTATION EITHER SIDE HOLDS IS KEPT, by its id.
//     Nothing in `common/agents.ts` removes one. A credential both changed
//     keeps the more severe status.
//   * AN AGENT THAT ENDED OR IS SUSPENDED HOLDS NO ACTIVE CREDENTIAL, so one
//     recorded or activated while the other process suspended the agent
//     follows it, as the act's own cascade would have had it.
//   * The histories are both kept, in time order, up to the cap. They are how
//     a stopped agent is known to have been restricted
//     (`Agents.wasRestricted()`), whichever act the record is of.
//
// A value that does not parse is taken from the store: every credential act
// refuses an agent whose records it cannot read, so that is the closed side.
// Hot path, as above; it does nothing for any entry that is not an agent.
// ---------------------------------------------------------------------------
const AGENT_STATE = 'stsagentlifecycle';
const AGENT_CHANGE = 'stsagentlifecyclechange';
const AGENT_RECORDS = 'stsagentcredential';
// Least severe first. A state not listed (pending) is below them all.
const AGENT_SEVERITY = ['active', 'restricted', 'suspended', 'quarantined',
                        'expired', 'revoked', 'terminated'];
const CREDENTIAL_SEVERITY = ['inactive', 'active', 'suspended', 'revoked'];
// The most recent events a history keeps: `CommonProperties`'
// AGENT_HISTORY_MAX, which this library may not require.
// `tests/agent_register_races.js` holds the two equal.
const AGENT_HISTORY_MAX = 16;
// What each ended or suspended state does to a credential, by the act that
// `Agents.cascade()` records it under.
const AGENT_CASCADE = {
  suspended: { act: 'suspend', to: 'suspended', from: ['active'] },
  quarantined: { act: 'suspend', to: 'suspended', from: ['active'] },
  expired: { act: 'expire', to: 'suspended', from: ['inactive', 'active'] },
  revoked: { act: 'revoke', to: 'revoked',
             from: ['inactive', 'active', 'suspended'] },
  terminated: { act: 'revoke', to: 'revoked',
                from: ['inactive', 'active', 'suspended'] }
};

// The JSON object an attribute holds: an empty one for no value, and null
// where the text is not an object.
function documentOf(values) {
  const text = listOf(values)[0];
  if (text === undefined || text === '') {
    return {};
  }
  let read;
  try {
    read = JSON.parse(String(text));
  } catch (e) {
    // This library has no logger. The caller keeps the store's value, and
    // `Agents.bundle()` logs the same text when it next reads it.
    read = e instanceof SyntaxError ? null : undefined;
  }
  return read && typeof read === 'object' && !Array.isArray(read)
    ? read : null;
}

// Two histories as one: every event once, by time, the most recent kept.
function eventsOf(one, other) {
  const out = [];
  const known = new Set();
  [].concat(Array.isArray(one) ? one : [], Array.isArray(other) ? other : [])
    .forEach(function (event) {
      const text = JSON.stringify(event);
      if (!known.has(text)) {
        known.add(text);
        out.push(event);
      }
    });
  return out.sort(function (a, b) {
    const x = String((a && a.at) || '');
    const y = String((b && b.at) || '');
    return x < y ? -1 : (x > y ? 1 : 0);
  }).slice(-AGENT_HISTORY_MAX);
}

// The last act alone, without the history that travels with it.
function lastAct(change) {
  return change ? Object.assign({}, change, { history: undefined }) : null;
}

function byId(list) {
  const out = new Map();
  (Array.isArray(list) ? list : []).forEach(function (row) {
    if (row && typeof row === 'object') {
      out.set(row.id, row);
    }
  });
  return out;
}

// Which side's act stands: theirs, unless only this process acted or its act
// is the more severe one.
function myActStands(b, m, t, changes) {
  const acted = function (side, change) {
    return !same(side[AGENT_STATE], b[AGENT_STATE]) ||
      !same(lastAct(change), lastAct(changes.base));
  };
  if (!acted(m, changes.mine)) {
    return false;
  }
  return !acted(t, changes.theirs) ||
    AGENT_SEVERITY.indexOf(listOf(m[AGENT_STATE])[0]) >
      AGENT_SEVERITY.indexOf(listOf(t[AGENT_STATE])[0]);
}

function mergeCredential(base, mine, theirs) {
  if (!theirs || !mine) {
    return theirs || mine;
  }
  if (same(mine, theirs) || same(mine, base)) {
    return theirs;
  }
  const kept = !same(theirs, base) &&
    CREDENTIAL_SEVERITY.indexOf(theirs.status) >=
      CREDENTIAL_SEVERITY.indexOf(mine.status) ? theirs : mine;
  return Object.assign({}, kept,
    { history: eventsOf(theirs.history, mine.history) });
}

// Both sides' rows in the store's order, this process's own after them.
function mergeRows(base, mine, theirs, merged) {
  const b = byId(base);
  const m = byId(mine);
  const out = byId(theirs);
  m.forEach(function (row, id) {
    out.set(id, merged(b.get(id), row, out.get(id)));
  });
  return Array.from(out.values());
}

function mergeAgent(b, m, t, out) {
  const names = [AGENT_STATE, AGENT_CHANGE, AGENT_RECORDS];
  const untouched = function (side) {
    return names.every(function (name) {
      return same(side[name], b[name]);
    });
  };
  if ((m[AGENT_STATE] === undefined && t[AGENT_STATE] === undefined) ||
      untouched(m) || untouched(t)) {
    // Not an agent, or one side alone changed these: decided above.
    return;
  }
  const changes = { base: documentOf(b[AGENT_CHANGE]),
                    mine: documentOf(m[AGENT_CHANGE]),
                    theirs: documentOf(t[AGENT_CHANGE]) };
  const stands = myActStands(b, m, t, changes);
  const act = (stands ? changes.mine : changes.theirs) || {};
  out[AGENT_STATE] = (stands ? m : t)[AGENT_STATE];
  if (changes.mine && changes.theirs) {
    out[AGENT_CHANGE] = [JSON.stringify(Object.assign({}, act, {
      history: eventsOf(changes.theirs.history, changes.mine.history) }))];
  } else {
    out[AGENT_CHANGE] = (stands ? m : t)[AGENT_CHANGE];
  }
  const records = [b, m, t].map(function (side) {
    return documentOf(side[AGENT_RECORDS]);
  });
  if (!records[1] || !records[2]) {
    out[AGENT_RECORDS] = t[AGENT_RECORDS];
    return;
  }
  const before = records[0] || {};
  const credentials = mergeRows(before.credentials, records[1].credentials,
                                records[2].credentials, mergeCredential);
  const attestations = mergeRows(before.attestations,
    records[1].attestations, records[2].attestations,
    function (_base, mine, theirs) {
      return theirs || mine;
    });
  const cascade = AGENT_CASCADE[listOf(out[AGENT_STATE])[0]];
  const followed = credentials.map(function (one) {
    if (!cascade || cascade.from.indexOf(one.status) < 0) {
      return one;
    }
    return Object.assign({}, one, { status: cascade.to,
      history: eventsOf(one.history, [{ at: String(act.at || ''),
        actor: String(act.actor || ''), act: cascade.act, from: one.status,
        to: cascade.to }]) });
  });
  if (followed.length || attestations.length) {
    out[AGENT_RECORDS] = [JSON.stringify({ credentials: followed,
                                           attestations: attestations })];
  }
}

// One side's attributes to look up by a name the other side holds, so with no
// prototype.
function attributesOf(entry) {
  return Object.assign(Object.create(null), entry && entry.attributes);
}

function mergeAttributes(base, mine, theirs) {
  const b = attributesOf(base);
  const m = attributesOf(mine);
  const t = attributesOf(theirs);
  const names = [];
  [m, t, b].forEach(function (side) {
    Object.keys(side).forEach(function (name) {
      if (names.indexOf(name) < 0) {
        names.push(name);
      }
    });
  });
  const out = Object.create(null);
  names.forEach(function (name) {
    let value;
    if (same(m[name], b[name])) {
      value = t[name];
    } else if (same(t[name], b[name]) || same(m[name], t[name])) {
      value = m[name];
    } else if (name === 'modifytimestamp') {
      // Generalized time, which sorts as a string.
      value = String(listOf(m[name])[0] || '') >
              String(listOf(t[name])[0] || '') ? m[name] : t[name];
    } else if (name === 'createtimestamp' || name === 'entryuuid') {
      value = t[name] !== undefined ? t[name] : m[name];
    } else if (byValue(name, b[name], m[name], t[name])) {
      value = mergeValues(b[name], m[name], t[name]);
    } else if (revokedElsewhere(name, m, t)) {
      value = t[name];
    } else {
      value = m[name];
    }
    if (value !== undefined) {
      out[name] = value;
    }
  });
  mergeAgent(b, m, t, out);
  return out;
}

// ---------------------------------------------------------------------------
// THE ONE QUESTION. `base`, `mine` and `theirs` are entries —
// `{ dn, attributes, createdAt, modifiedAt, origin }` — or null (base: this
// process believed the DN held nothing; theirs: the store holds nothing).
//
// Answers `{ outcome, entry }`:
//   'mine'    — write mine as it is (nothing of theirs is lost by doing so);
//   'merged'  — write `entry`, which differs from mine;
//   'theirs'  — the store's entry wins whole; write nothing, take `entry` here;
//   'deleted' — another node deleted it; write nothing, remove it here.
// ---------------------------------------------------------------------------
/**
 * Decides what survives when this process's write of a directory entry meets
 * the row another node committed.
 *
 * Each argument is an entry (`{ dn, attributes, createdAt, modifiedAt,
 * origin }`) or null. `entryUUID` decides whether two writes are one entry: a
 * different entry at the same DN makes the first committed win, and a row gone
 * from the store that this process had seen was deleted elsewhere.
 * @param base - the entry as this process last wrote or applied it, or null
 * @param mine - the live entry this process wants to write, or null
 * @param theirs - the row in the store, read under lock, or null
 * @param guard - optional (#2503): a clause `{ compared, written }` of
 * lower-cased attribute names, or a list of them; a clause holds while every
 * compared attribute in the store is still the base's
 * @returns `{ outcome, entry }`, where outcome is 'mine' (write mine),
 * 'merged' (write `entry`), 'theirs' (write nothing, adopt `entry` here) or
 * 'deleted' (write nothing, remove the entry here); with `conflicts`, every
 * attribute that took theirs, when a clause of the guard did not hold
 */
// ---------------------------------------------------------------------------
// TWO PROCESSES CREATED ONE ENTRY, AND NEITHER KNEW (2026-10-02). With no
// base and two entryUUIDs, this answered `theirs` whole, and whatever this
// process had put in its own copy since creating it was lost. Two nodes seed
// a new realm's role groups each, and a grant made on the node that committed
// second added a member nothing ever wrote: `sts_realm_administrators` in the
// cluster mode (CI run 36967212793) granted Admin Write, was answered 200,
// and was refused STS-ADMIN-0797 by both nodes.
//
// The first committed is still the entry — its entryUUID and every value it
// holds alone (applyEntry() keeps this process's entryUUID as an alias) — and
// what mine holds besides is added to it: an attribute theirs lacks, and the
// values of a list attribute theirs does not hold. A single value both set
// differently stays theirs. Answered `theirs` when mine adds nothing.
// ---------------------------------------------------------------------------
/**
 * Merges two independent creations of one entry: theirs, committed first,
 * plus what mine holds that theirs does not.
 *
 * @param mine - the entry this process created and wants to write
 * @param theirs - the entry another process created and committed
 * @returns `{ outcome, entry }`: 'theirs' when mine adds nothing, else
 *   'merged'
 */
function mergeCreations(mine, theirs) {
  const m = attributesOf(mine);
  const t = attributesOf(theirs);
  const out = Object.create(null);
  Object.keys(t).forEach(function (name) {
    out[name] = t[name];
  });
  Object.keys(m).forEach(function (name) {
    if (name === 'entryuuid' || name === 'createtimestamp' ||
        name === 'modifytimestamp') {
      return;
    }
    if (t[name] === undefined) {
      out[name] = m[name];
      return;
    }
    if (MULTI.indexOf(name) >= 0 || countOf(m[name]) > 1 ||
        countOf(t[name]) > 1) {
      out[name] = mergeValues([], m[name], t[name]);
    }
  });
  if (same(out, t)) {
    return { outcome: 'theirs', entry: theirs };
  }
  const merged = {
    dn: theirs.dn,
    attributes: out,
    createdAt: theirs.createdAt || mine.createdAt || null,
    modifiedAt: String(mine.modifiedAt || '') >= String(theirs.modifiedAt || '')
      ? (mine.modifiedAt || null) : (theirs.modifiedAt || null)
  };
  if (theirs.origin || mine.origin) {
    merged.origin = theirs.origin || mine.origin;
  }
  return { outcome: 'merged', entry: merged };
}

// ---------------------------------------------------------------------------
// A GUARDED WRITE: THE COMPARE IS DECIDED HERE, AGAINST THE ROW UNDER LOCK
// (#2503, 2026-12-08).
//
// A door that compares before it writes (`ldap/person_editor.ts`'s `seen`
// token, a password hash upgraded only while the entry still holds the hash
// that verified, Kerberos keys written only while the password they were
// derived from is still the stored one) compared against THIS PROCESS'S copy
// of the entry. Request workers and nodes share only the store, so two
// writers on two processes could each pass their own compare, and the merge
// above then kept the later one: the lost update the compare exists to stop.
//
// `guard` is one clause `{ compared, written }` or a list of them (several
// writes of one entry in one flush), each lower-cased attribute names: a
// clause holds only while every `compared` attribute in the store is still
// what this process based its change on (`base`), which is exactly "nobody
// outside this process changed it since I last saw the store". A process's
// own writes are already serialised in it (the door's compare and write run
// in one turn), so the base is the right yardstick: anything the store holds
// that the base does not was written elsewhere and not seen by the compare.
// When a clause fails its write does NOT hold: its `compared` and `written`
// attributes take THEIRS, the rest of the entry merges as it always did, and
// the answer carries `conflicts` — every attribute that took theirs — so the
// door can refuse.
//
// A clause may carry `yields`, the attributes that take theirs when it fails
// (default: compared and written). `persistence.js` leaves out an attribute
// a LATER write of this process changed again after the guarded one, in the
// same flush: that later write is its own, unguarded or with a clause of its
// own, and an unguarded write stays last-writer-wins whatever another write
// in its flush was guarded on. The failed clause still reports every name
// it covers, so its door hears that its compare did not hold.
//
// No guard, no change: a write without one stays last-writer-wins by the rules
// above, as in 1.1. A row gone from the store (`deleted`) or replaced by a
// different entry (`theirs`) fails every clause.
// ---------------------------------------------------------------------------
function clausesOf(guard) {
  if (!guard) {
    return [];
  }
  return (Array.isArray(guard) ? guard : [guard]).filter(function (one) {
    return one && one.compared && one.compared.length;
  });
}

// Every attribute a clause names, compared or written.
function namesOf(clauses) {
  const out = [];
  clauses.forEach(function (one) {
    one.compared.concat(one.written || []).forEach(function (name) {
      if (out.indexOf(name) < 0) {
        out.push(name);
      }
    });
  });
  return out;
}

// The clauses whose compared attributes moved between base and theirs.
function failedClauses(clauses, base, theirs) {
  const b = (base && base.attributes) || {};
  const t = (theirs && theirs.attributes) || {};
  return clauses.filter(function (one) {
    return one.compared.some(function (name) {
      return !same(t[name], b[name]);
    });
  });
}

// The attributes the failed clauses put back to theirs: each clause's
// `yields` where it says, else everything it names.
function yieldsOf(clauses) {
  const out = [];
  clauses.forEach(function (one) {
    const names = Array.isArray(one.yields)
      ? one.yields : one.compared.concat(one.written || []);
    names.forEach(function (name) {
      if (out.indexOf(name) < 0) {
        out.push(name);
      }
    });
  });
  return out;
}

// The merged attributes with `names` put back to theirs.
function yieldGuarded(attributes, names, theirs) {
  const t = (theirs && theirs.attributes) || {};
  const out = Object.assign(Object.create(null), attributes);
  names.forEach(function (name) {
    if (t[name] === undefined) {
      delete out[name];
    } else {
      out[name] = t[name];
    }
  });
  return out;
}

// A GUARDED WRITE THAT CANNOT BE DECIDED is refused whole: a person
// PROJECTED into a visiting cell is decided at their home (#98,
// `common/cell_sessions.ts`, `projection-write-guarded`), and when home
// cannot be asked — unreachable, or too old to know the operation — the
// tiered driver asks this for the row: mine with every clause's attributes
// put back to the base (what was projected), and every name the clauses
// cover as `conflicts`. It is never written unguarded.
function refuseGuarded(base, mine, guard) {
  const clauses = clausesOf(guard);
  if (!clauses.length || !mine) {
    return { entry: mine, conflicts: [] };
  }
  const before = typeof base === 'string' ? JSON.parse(base) : base;
  return {
    entry: Object.assign({}, mine, {
      attributes: yieldGuarded(mine.attributes || {}, yieldsOf(clauses),
                               before)
    }),
    conflicts: namesOf(clauses)
  };
}

function mergeEntry(base, mine, theirs, guard) {
  if (!mine) {
    // A delete is written as a delete and never reaches here; answered for a
    // caller that merges a replicated row into a pending local delete.
    return { outcome: 'deleted', entry: null };
  }
  const clauses = clausesOf(guard);
  const mu = uuidOf(mine);
  if (!theirs) {
    if (!base) {
      return { outcome: 'mine', entry: mine };
    }
    const bu = uuidOf(base);
    if (mu && bu && mu !== bu) {
      // Deleted and added again HERE, inside one flush.
      return { outcome: 'mine', entry: mine };
    }
    return clauses.length
      ? { outcome: 'deleted', entry: null, conflicts: namesOf(clauses) }
      : { outcome: 'deleted', entry: null };
  }
  const tu = uuidOf(theirs);
  let effectiveBase = base;
  if (!base) {
    if (mu && tu && mu !== tu) {
      const created = mergeCreations(mine, theirs);
      if (clauses.length) {
        created.conflicts = namesOf(clauses);
      }
      return created;
    }
    effectiveBase = { attributes: {} };
  } else {
    const bu = uuidOf(base);
    if (bu && tu && tu !== bu) {
      // The store holds a different entry at this DN than the one this
      // process based its change on: deleted and created again elsewhere. If
      // mine is a re-creation too, the one that committed first wins.
      return clauses.length
        ? { outcome: 'theirs', entry: theirs, conflicts: namesOf(clauses) }
        : { outcome: 'theirs', entry: theirs };
    }
    if (bu && mu && mu !== bu) {
      // Deleted and created again here: the old entry's changes elsewhere are
      // changes to an entry that no longer exists.
      return { outcome: 'mine', entry: mine };
    }
  }
  const failed = clauses.length
    ? failedClauses(clauses, effectiveBase, theirs) : [];
  const conflicts = namesOf(failed);
  let attributes = mergeAttributes(effectiveBase, mine, theirs);
  if (conflicts.length) {
    attributes = yieldGuarded(attributes, yieldsOf(failed), theirs);
  }
  const merged = {
    dn: mine.dn,
    attributes: attributes,
    createdAt: theirs.createdAt || mine.createdAt || null,
    modifiedAt: String(mine.modifiedAt || '') >= String(theirs.modifiedAt || '')
      ? (mine.modifiedAt || null) : (theirs.modifiedAt || null)
  };
  const origin = theirs.origin || mine.origin;
  if (origin) {
    merged.origin = origin;
  }
  if (conflicts.length) {
    // ALWAYS AN OUTCOME, even where the values came out equal to mine: the
    // process that wrote must hear that its compare did not hold.
    return { outcome: 'merged', entry: merged, conflicts: conflicts };
  }
  if (same(attributes, mine.attributes)) {
    return { outcome: 'mine', entry: mine };
  }
  return { outcome: 'merged', entry: merged };
}

// The canonical JSON of an entry read out of the store, in the key order a
// live entry has (`putEntry()` builds dn, attributes, createdAt, modifiedAt,
// origin). The shadow compares strings, so a row that arrived with another
// key order would otherwise look changed on every flush.
/**
 * Serialises an entry read from the store in the key order a live entry has.
 *
 * The shadow compares strings, so a row that arrived with another key order
 * would otherwise look changed on every flush.
 * @param entry - the entry to serialise, or null
 * @returns the canonical JSON string, or null for no entry
 */
function canonicalJson(entry) {
  if (!entry) {
    return null;
  }
  const out = { dn: entry.dn, attributes: entry.attributes || {},
                createdAt: entry.createdAt || null,
                modifiedAt: entry.modifiedAt || entry.createdAt || null };
  if (entry.origin) {
    out.origin = entry.origin;
  }
  return JSON.stringify(out);
}

/**
 * A change made to a creation AFTER it was sent and lost to another
 * process's (#3327): merged into the entry that won, whose entryUUID all
 * three then carry, because the two creations are one entry from here on.
 * Merged as they are, the change is of "a different entry" and is dropped.
 *
 * @param sent - the creation as it was sent
 * @param mine - it as it is here now
 * @param stored - the entry the store holds
 * @returns the merged entry
 */
function mergeIntoWinner(sent, mine, stored) {
  const uuid = uuidOf(stored);
  const as = function (entry) {
    return Object.assign({}, entry, { attributes:
      Object.assign(attributesOf(entry), { entryuuid: [uuid] }) });
  };
  return mergeEntry(as(sent), as(mine), stored).entry || stored;
}

/**
 * The three-way merge of a directory entry written by two nodes at once.
 *
 * A library with no requires: the postgres driver calls it inside the flush's
 * transaction, and `persistence.js` calls it again for a write that raced the
 * flush.
 * @namespace
 */
module.exports = {
  mergeIntoWinner: mergeIntoWinner,
  SINGLE: SINGLE,
  MULTI: MULTI,
  AGENT_HISTORY_MAX: AGENT_HISTORY_MAX,
  mergeEntry: mergeEntry,
  mergeValues: mergeValues,
  byValue: byValue,
  uuidOf: uuidOf,
  deleteMisses: deleteMisses,
  canonicalJson: canonicalJson,
  clausesOf: clausesOf,
  namesOf: namesOf,
  yieldsOf: yieldsOf,
  refuseGuarded: refuseGuarded
};
