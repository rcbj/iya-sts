// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/xacml_policy_revisions.js
//
// ===========================================================================
// THE XACML POLICY REPOSITORY'S SERVER-ASSIGNED REVISIONS (#2352).
//
// rcbj, 2026-11-30: "Every policy document should have a version # attached
// to it. Make sure we're dealing with the most recent version of each." A
// revision the service assigns from a counter every process and node shares,
// recorded on each policy entry (`xacmlRevision`) and on `ou=policies`
// (`xacmlRepositoryRevision`). `xacml/xacml_store.ts` argues the design.
//
//   R1. THE BACKFILL: entries written before revisions are numbered by the
//       first settle, one revision for all of them, and the container
//       records it; a second settle numbers nothing.
//   R2. EVERY CHANGE BUMPS IT ONCE: an add; a rewrite that changes nothing
//       does not; a change of root (two writes in one turn) is one
//       revision on both entries; a disable; a DELETION raises the
//       repository's revision with no entry left carrying it.
//   R3. A CHANGE THROUGH ANY DOOR: an edit made under the store (an
//       ldapmodify, an LDIF restore) is numbered at the next settle.
//   R4. A RESTART WITH NO SHARED COUNTER (memory, ldif): the counter's map is
//       empty and the next revision is still above the directory's.
//   R5. CONCURRENT CHANGES: writes in separate turns, settled concurrently,
//       leave every entry numbered and the repository at the highest.
//   N1. `cluster_counters.next()`: fifty concurrent takes in memory are
//       1..50, once each; over a SHARED store double whose advance is the
//       driver's conditional upsert (two callers, random delays), forty
//       takes are forty distinct numbers, consecutive; `floor` is honoured.
//   N2. The counter and the claim are the global tier's (`tiers.js`).
//   P1. The pull scoped to an application carries each row's revision.
//   H1. The heartbeat's `policyRevision`: validated like the counters
//       (400 STS-XACML-0331); a PEP that reports the current revision with
//       the current token is current, one revision behind it is not, one
//       that clears it or never sent it is current by its token alone.
//
// IN A CHILD PROCESS (`xacml_pep_heartbeat_writes.js`'s arrangement): a
// stand-in directory is installed in both slots, once per process.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'xacml_policy_revisions',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// Runs in the child. Stringified, so it may use nothing from this file's
// scope; a `node -e` child is exempt from the Entering/Leaving rule.
function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const OUT = process.env.REV_OUT;
  const ROOT = process.env.REV_ROOT;
  const nodeFs = require('fs');
  const NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
  const DENY = 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:' +
               'deny-overrides';
  const doc = function (id, effect) {
    return '<Policy xmlns="' + NS + '" PolicyId="' + id + '" Version="1.0" ' +
      'RuleCombiningAlgId="' + DENY + '"><Target/>' +
      '<Rule RuleId="' + id + ':r" Effect="' + (effect || 'Permit') +
      '"/></Policy>';
  };
  const lower = function (attributes) {
    const out = {};
    Object.keys(attributes || {}).forEach(function (key) {
      const value = attributes[key];
      out[key.toLowerCase()] = Array.isArray(value) ? value.slice(0)
                                                    : [String(value)];
    });
    return out;
  };
  (async function () {
    const store = require(ROOT + '/xacml/xacml_store');
    const counters = require(ROOT + '/cluster/cluster_counters');
    const claims = require(ROOT + '/cluster/cluster_claims');
    const tiers = require(ROOT + '/persistence/tiers');
    const registry = require(ROOT + '/xacml/xacml_pep_registry');

    // ou=policies, held here, with the container's own attributes.
    const entries = new Map();
    let container = { objectclass: ['top', 'organizationalUnit'],
                      ou: ['policies'] };
    // The directory's clock for ou=policies: every write UNDER it moves it,
    // a write of the container itself does not (`ldap_server.js`'s
    // subtreeVersion()). `listings` counts the walks of the container.
    let clock = 1;
    let listings = 0;
    const touch = function () {
      clock += 1;
    };
    let observed = 0;
    store.setChangeObserver(function () {
      observed += 1;
    });
    store.setDirectory({
      policyGeneration: function () {
        return clock;
      },
      allPolicies: function () {
        listings += 1;
        return Array.from(entries.entries()).map(function (pair) {
          return { name: pair[0], dn: 'cn=' + pair[0] + ',ou=policies',
                   attributes: pair[1] };
        });
      },
      writePolicy: function (name, attributes) {
        entries.set(name, lower(attributes));
        touch();
        return true;
      },
      deletePolicy: function (name) {
        touch();
        return entries.delete(name);
      },
      stampPolicy: function (name, extra) {
        if (!entries.has(name)) {
          return false;
        }
        entries.set(name, Object.assign({}, entries.get(name), lower(extra)));
        touch();
        return true;
      },
      policyRepository: function () {
        return { dn: 'ou=policies', attributes: container };
      },
      stampPolicyRepository: function (extra) {
        container = Object.assign({}, container, lower(extra));
        return true;
      }
    });
    const revisionOf = function (name) {
      const row = store.read(name);
      return row ? row.revision : undefined;
    };
    const containerRevision = function () {
      return Number((container.xacmlrepositoryrevision || [0])[0]);
    };

    // -----------------------------------------------------------------
    // R1. THE BACKFILL.
    // -----------------------------------------------------------------
    // Written as a store before #2352 left them: no revision attributes.
    entries.set('a', lower({ objectClass: ['top', 'xacmlPolicy'],
      xacmlPolicyId: 'urn:t:a', xacmlPolicyDocument: doc('urn:t:a'),
      xacmlEnabled: 'TRUE', xacmlIsRoot: 'TRUE' }));
    entries.set('b', lower({ objectClass: ['top', 'xacmlPolicy'],
      xacmlPolicyId: 'urn:t:b', xacmlPolicyDocument: doc('urn:t:b'),
      xacmlEnabled: 'TRUE', xacmlIsRoot: 'FALSE' }));
    note(store.revision() === 0 && store.revisionState().pending,
         'R1. entries from before revisions carry none, and a reconcile has ' +
         'work to do', JSON.stringify(store.revisionState()));
    const observedBefore = observed;
    const first = await store.settleRevisions();
    note(first === 1 && revisionOf('a') === 1 && revisionOf('b') === 1 &&
         containerRevision() === 1,
         'R1. the first settle numbers every entry with ONE revision, 1, ' +
         'and the container records it',
         JSON.stringify({ first: first, a: revisionOf('a'),
                          b: revisionOf('b'), c: containerRevision() }));
    const again = await store.settleRevisions();
    note(again === 1 && !store.revisionState().pending,
         'R1. a second settle numbers nothing', String(again));
    note(observed === observedBefore,
         'R1. a reconcile that only STAMPS tells no change observer: no ' +
         'nudge and no pep-policies-changed for a revision alone',
         String(observed - observedBefore));

    // -----------------------------------------------------------------
    // R2. EVERY CHANGE BUMPS IT ONCE.
    // -----------------------------------------------------------------
    const added = store.write('c', doc('urn:t:c'));
    const afterAdd = await store.settleRevisions();
    note(added.ok && afterAdd === 2 && revisionOf('c') === 2 &&
         revisionOf('a') === 1 && revisionOf('b') === 1,
         'R2. an add is revision 2, on the added entry alone',
         JSON.stringify({ added: added, rev: afterAdd,
                          c: revisionOf('c'), a: revisionOf('a') }));
    store.write('c', doc('urn:t:c'));
    const afterSame = await store.settleRevisions();
    note(afterSame === 2 && revisionOf('c') === 2,
         'R2. a rewrite that changes nothing is no revision: the revision ' +
         'is carried forward with its digest', String(afterSame));
    // set-root's two writes, in one turn.
    store.write('a', doc('urn:t:a'), { isRoot: false });
    store.write('c', doc('urn:t:c'), { isRoot: true });
    const afterRoot = await store.settleRevisions();
    note(afterRoot === 3 && revisionOf('a') === 3 && revisionOf('c') === 3 &&
         revisionOf('b') === 1,
         'R2. a change of root, two writes in one turn, is ONE revision on ' +
         'both entries',
         JSON.stringify({ rev: afterRoot, a: revisionOf('a'),
                          c: revisionOf('c'), b: revisionOf('b') }));
    store.write('b', doc('urn:t:b'), { enabled: false });
    const afterDisable = await store.settleRevisions();
    note(afterDisable === 4 && revisionOf('b') === 4,
         'R2. a disable is a revision', String(afterDisable));
    store.remove('b');
    const afterDelete = await store.settleRevisions();
    const carried = store.all().map(function (row) {
      return row.revision;
    });
    note(afterDelete === 5 && containerRevision() === 5 &&
         carried.indexOf(5) < 0,
         'R2. a DELETION raises the repository revision, 5, though no ' +
         'entry is left to carry it',
         JSON.stringify({ rev: afterDelete, entries: carried }));

    // -----------------------------------------------------------------
    // R3. A CHANGE THROUGH ANY DOOR.
    // -----------------------------------------------------------------
    const held = entries.get('a');
    held.xacmlpolicydocument = [doc('urn:t:a', 'Deny')];
    touch();
    note(store.revision() === 5 && store.revisionState().pending,
         'R3. an edit under the store (an ldapmodify) is seen as pending',
         JSON.stringify(store.revisionState()));
    const afterOob = await store.settleRevisions();
    note(afterOob === 6 && revisionOf('a') === 6,
         'R3. and numbered at the next settle', String(afterOob));

    // -----------------------------------------------------------------
    // R4. A RESTART WITH NO SHARED COUNTER.
    // -----------------------------------------------------------------
    counters.reset();
    claims.reset();
    store.write('c', doc('urn:t:c', 'Deny'), { isRoot: true });
    const afterRestart = await store.settleRevisions();
    note(afterRestart === 7 && revisionOf('c') === 7,
         'R4. with the counter\'s memory gone, the next revision is still ' +
         'above the directory\'s (7, never 1)', String(afterRestart));

    // -----------------------------------------------------------------
    // R5. CONCURRENT CHANGES.
    // -----------------------------------------------------------------
    const settled = await Promise.all([0, 1, 2, 3, 4].map(function (i) {
      return new Promise(function (resolve) {
        setImmediate(function () {
          store.write('n' + i, doc('urn:t:n' + i));
          resolve(store.settleRevisions());
        });
      });
    }));
    const numbered = store.all().filter(function (row) {
      return /^n/.test(row.name);
    }).map(function (row) {
      return row.revision;
    });
    const top = store.revision();
    note(numbered.length === 5 && numbered.every(function (one) {
      return typeof one === 'number' && one > 7 && one <= top;
    }) && !store.revisionState().pending && containerRevision() === top &&
         settled.every(function (one, i) {
           return i === 0 || one >= settled[i - 1];
         }),
         'R5. five writes in separate turns, settled concurrently: every ' +
         'entry numbered above 7, none above the repository\'s, and the ' +
         'settles resolve in order',
         JSON.stringify({ numbered: numbered, top: top, settled: settled }));

    // -----------------------------------------------------------------
    // D1. WHAT DOES NOT CHANGE A DECISION IS NOT A REVISION.
    // -----------------------------------------------------------------
    const beforeDescription = await store.settleRevisions();
    const describedRow = store.read('n0');
    store.write('n0', describedRow.document, { description: 'new words' });
    const afterDescription = await store.settleRevisions();
    note(afterDescription === beforeDescription,
         'D1. a new description is no revision: it changes no decision',
         beforeDescription + ' -> ' + afterDescription);

    // -----------------------------------------------------------------
    // C1. A POLL THAT CHANGES NOTHING DOES NO PER-ENTRY WORK.
    // -----------------------------------------------------------------
    const XacmlStore = store.XacmlStore;
    let digests = 0;
    const counted = new XacmlStore(Object.assign(XacmlStore.defaultDeps(), {
      sha256Hex: function (text) {
        digests += 1;
        return require(ROOT + '/common/crypto').digest('sha256', text, 'hex');
      }
    }));
    await counted.settle();
    counted.revision();
    digests = 0;
    listings = 0;
    for (let i = 0; i < 20; i++) {
      await counted.settle();
      counted.revision();
      counted.revisionState();
    }
    note(digests === 0 && listings === 0,
         'C1. twenty polls, settles and reads that change nothing digest ' +
         'no entry and list ou=policies not once: the state is cached on ' +
         'the directory\'s clock',
         JSON.stringify({ digests: digests, listings: listings }));
    entries.get('n1').xacmlpolicydocument = [doc('urn:t:n1', 'Deny')];
    touch();
    counted.revisionState();
    note(digests === entries.size + 1 && listings === 1,
         'C1. a move of the clock is one listing and one digest per entry ' +
         'and one for the repository',
         JSON.stringify({ digests: digests, listings: listings,
                          entries: entries.size }));
    await store.settleRevisions();

    // -----------------------------------------------------------------
    // B1. THE ANSWERED REVISION NEVER DECREASES: A RESTORE.
    // -----------------------------------------------------------------
    const copy = function () {
      const out = new Map();
      entries.forEach(function (value, key) {
        out.set(key, JSON.parse(JSON.stringify(value)));
      });
      return { entries: out, container: JSON.parse(JSON.stringify(container)) };
    };
    const snapshot = copy();
    const snapshotRevision = await store.settleRevisions();
    store.write('n2', doc('urn:t:n2', 'Deny'));
    await store.settleRevisions();
    store.remove('n3');
    const beforeRestore = await store.settleRevisions();
    entries.clear();
    snapshot.entries.forEach(function (value, key) {
      entries.set(key, value);
    });
    container = snapshot.container;
    touch();
    note(store.revision() === snapshotRevision &&
         snapshotRevision < beforeRestore,
         'B1. a restored ou=policies records an older, lower revision and ' +
         'digests that match themselves',
         snapshotRevision + ' < ' + beforeRestore);
    const afterRestore = await store.settleRevisions();
    const restamped = store.all().every(function (row) {
      return row.revision === afterRestore;
    });
    note(afterRestore > beforeRestore && restamped,
         'B1. the settle after the restore answers ABOVE every revision ' +
         'answered before, and re-stamps every entry with it, so the ' +
         'restored content is the newest a PEP can hold',
         JSON.stringify({ before: beforeRestore, after: afterRestore,
                          restamped: restamped }));

    // -----------------------------------------------------------------
    // B2. TAMPERING.
    // -----------------------------------------------------------------
    container.xacmlrepositoryrevision = ['1'];
    const lowered = await store.settleRevisions();
    note(lowered > afterRestore,
         'B2. an ldapmodify LOWERING xacmlRepositoryRevision is a ' +
         'rollback: the next answer is above the last',
         afterRestore + ' -> ' + lowered);
    entries.get('a').xacmlrevision = ['999999'];
    touch();
    const raised = await store.settleRevisions();
    note(revisionOf('a') <= raised && revisionOf('a') < 999999 &&
         raised < 999999,
         'B2. an ldapmodify RAISING an entry\'s xacmlRevision above ' +
         'anything the counter handed out is re-stamped',
         JSON.stringify({ a: revisionOf('a'), repository: raised }));
    entries.get('a').xacmlrevisiondigest = ['forged'];
    touch();
    const redigested = await store.settleRevisions();
    note(redigested > raised && revisionOf('a') === redigested,
         'B2. an entry whose digest was overwritten is numbered again',
         raised + ' -> ' + redigested);

    // -----------------------------------------------------------------
    // W1. ONE NUMBER IS NEVER ANSWERED FOR TWO SETS: ANOTHER NODE HOLDS
    //     THE CHANGE. This process's claims and counter are the "store";
    //     the test is node A, taking the claim and the number through the
    //     same primitives, and the store under test is node B.
    // -----------------------------------------------------------------
    entries.get('n4').xacmlpolicydocument = [doc('urn:t:n4', 'Deny')];
    touch();
    const changed = store.revisionState();
    const realmId = require(ROOT + '/common/realms').currentId();
    const heldByA = await claims.claim({ scope: 'xacml.policy-revision',
      realm: realmId, ttlMs: 30000,
      value: realmId + '\n' + changed.fingerprint + '\n' +
             changed.revision });
    const started = Date.now();
    let resolvedAt = 0;
    const nodeB = store.settle().then(function (answer) {
      resolvedAt = Date.now();
      return answer;
    });
    await new Promise(function (resolve) {
      setTimeout(resolve, 400);
    });
    note(heldByA.ok && resolvedAt === 0,
         'W1. node B does not answer while node A holds the change: it ' +
         'waits rather than sending changed content under the old number');
    const takenByA = await counters.next({ scope: 'xacml.policy-revision',
      key: 'repository', realm: realmId, floor: changed.revision });
    store.all().forEach(function (row) {
      const digest = store.contentDigestOf(row);
      if (row.revisionDigest !== digest) {
        entries.get(row.name).xacmlrevision = [String(takenByA.value)];
        entries.get(row.name).xacmlrevisiondigest = [digest];
      }
    });
    touch();
    container.xacmlrepositoryrevision = [String(takenByA.value)];
    container.xacmlrepositorydigest = [changed.fingerprint];
    const answerB = await nodeB;
    const highestAfter = await counters.highest({
      scope: 'xacml.policy-revision', key: 'repository', realm: realmId });
    note(answerB.settled && answerB.revision === takenByA.value &&
         resolvedAt - started >= 400 && highestAfter.highest === takenByA.value,
         'W1. node B answers once node A\'s stamp reaches it, with A\'s ' +
         'number, and takes no number of its own for the same change',
         JSON.stringify({ answer: answerB, a: takenByA.value,
                          waitedMs: resolvedAt - started,
                          counter: highestAfter.highest }));
    // W2. A HOLDER THAT DIED: its claim lapses and B takes it over.
    entries.get('n4').xacmlpolicydocument = [doc('urn:t:n4')];
    touch();
    const changed2 = store.revisionState();
    await claims.claim({ scope: 'xacml.policy-revision', realm: realmId,
      ttlMs: 1000,
      value: realmId + '\n' + changed2.fingerprint + '\n' +
             changed2.revision });
    const started2 = Date.now();
    const answer2 = await store.settle();
    note(answer2.settled && answer2.revision === takenByA.value + 1 &&
         Date.now() - started2 >= 900,
         'W2. when the holder dies, node B takes the change over once the ' +
         'claim lapses, and numbers it',
         JSON.stringify({ answer: answer2,
                          waitedMs: Date.now() - started2 }));

    // -----------------------------------------------------------------
    // O1-O3. A STORE OUTAGE IS NOT A POLICY CHANGE (#2376): the counter's
    // high-water mark cannot be read.
    // -----------------------------------------------------------------
    const realHighest = counters.highest;
    let highestAsked = 0;
    counters.highest = function () {
      highestAsked += 1;
      return Promise.resolve({ ok: false, reason: 'store',
                               why: 'the store is down (test)' });
    };
    try {
      const steady = await store.settle();
      touch();
      const servedOutage = await store.settle();
      note(highestAsked === 1 && servedOutage.settled &&
           servedOutage.revision === steady.revision,
           'O1. an unrelated move of the clock while the mark cannot be ' +
           'read serves the revision recorded: no 503 for a password write',
           JSON.stringify({ asked: highestAsked, steady: steady,
                            served: servedOutage }));
      // OB. Ten more polls during the outage, each after a move of the
      // clock: the record is served, and the counter is not asked again
      // inside the retry interval.
      const servedAgain = [];
      for (let i = 0; i < 10; i++) {
        touch();
        servedAgain.push(await store.settleForAnswer());
      }
      note(highestAsked === 1 && servedAgain.every(function (one) {
        return one.settled && one.revision === steady.revision;
      }),
           'OB. ten polls during an outage are served from the record and ' +
           'ask the counter not once more: one attempt per interval, not ' +
           'one per poll', 'asked=' + highestAsked);
      const elsewhere = await require(ROOT + '/common/realms').run(
        'never-checked', function () {
          return store.settle();
        });
      note(!elsewhere.settled,
           'O3. a realm whose mark was never read is unsettled while it ' +
           'cannot be read', JSON.stringify(elsewhere));
      entries.get('n4').xacmlpolicydocument = [doc('urn:t:n4', 'Deny')];
      touch();
      const pendingOutage = await store.settle();
      note(!pendingOutage.settled,
           'O2. a policy change pending while the mark cannot be read is ' +
           'unsettled: a 503, not new content under the old number',
           JSON.stringify(pendingOutage));
    } finally {
      counters.highest = realHighest;
    }
    const recovered = await store.settle();
    note(recovered.settled,
         'O. once the mark can be read again the pending change is ' +
         'numbered', JSON.stringify(recovered));

    // -----------------------------------------------------------------
    // OH. A STORE THAT HANGS (#2376): the mark's read is bounded inside an
    // answer, and the record is served within the answer's wait.
    // -----------------------------------------------------------------
    const hangRealm = require(ROOT + '/common/realms');
    const primed = await hangRealm.run('hang-realm', function () {
      return store.settle();
    });
    const workingHighest = counters.highest;
    counters.highest = function () {
      return new Promise(function () {
        // Never answers: a store that hangs.
      });
    };
    // The service's bounds are unref'd timers, which hold no process open;
    // a server's listeners do. This child has none, so a timer of its own
    // keeps it alive while the only pending work is a read that never
    // answers.
    const keepAlive = setTimeout(function () {
      return undefined;
    }, 30000);
    try {
      touch();
      const hangStarted = Date.now();
      const hung = await hangRealm.run('hang-realm', function () {
        return store.settleForAnswer();
      });
      const hangMs = Date.now() - hangStarted;
      note(primed.settled && hung.settled &&
           hung.revision === primed.revision && hangMs < 2500,
           'OH. a counter read that never answers is given up after its ' +
           'bound and the revision recorded is served inside the ' +
           'answer\'s wait, not a 503',
           JSON.stringify({ primed: primed, hung: hung, ms: hangMs }));
    } finally {
      clearTimeout(keepAlive);
      counters.highest = workingHighest;
    }

    // -----------------------------------------------------------------
    // F1-F2. A DEAD CLAIM HOLDER (#2376): concurrent pulls share one
    // flight and each returns within the answer's bound; the takeover still
    // happens in the background.
    // -----------------------------------------------------------------
    entries.get('n4').xacmlpolicydocument = [doc('urn:t:n4')];
    touch();
    const deadState = store.revisionState();
    await claims.claim({ scope: 'xacml.policy-revision', realm: realmId,
      ttlMs: 6000,
      value: realmId + '\n' + deadState.fingerprint + '\n' +
             deadState.revision });
    let claimsAsked = 0;
    const realClaim = claims.claim;
    claims.claim = function (opts) {
      claimsAsked += 1;
      return realClaim(opts);
    };
    try {
      const pullsStarted = Date.now();
      const pulls = await Promise.all(Array.from({ length: 12 },
        function () {
          return store.settleForAnswer().then(function (answer) {
            return { answer: answer, ms: Date.now() - pullsStarted };
          });
        }));
      const slowest = Math.max.apply(null, pulls.map(function (one) {
        return one.ms;
      }));
      note(pulls.every(function (one) {
        return !one.answer.settled;
      }) && slowest < 4500 && slowest >= 2900,
           'F1. twelve concurrent pulls during a dead holder each answer ' +
           'unsettled (a 503) at the three-second bound, not one after ' +
           'another', 'slowest=' + slowest + 'ms');
      // Every 100 ms for about three seconds: one flight asking, not twelve.
      note(claimsAsked > 0 && claimsAsked < 60,
           'F1. they share ONE flight: the claim is asked by one waiter, ' +
           'not one per pull', 'claims asked=' + claimsAsked);
      const takenOver = await store.settle();
      note(takenOver.settled &&
           takenOver.revision === deadState.revision + 1 &&
           Date.now() - pullsStarted >= 5500,
           'F2. the flight goes on in the background and takes the change ' +
           'over once the dead holder\'s claim lapses',
           JSON.stringify({ answer: takenOver,
                            ms: Date.now() - pullsStarted }));
    } finally {
      claims.claim = realClaim;
    }

    // -----------------------------------------------------------------
    // N1. `cluster_counters.next()`.
    // -----------------------------------------------------------------
    const taken = await Promise.all(Array.from({ length: 50 }, function () {
      return counters.next({ scope: 'test.seq', key: 'k', realm: '' });
    }));
    const values = taken.map(function (one) {
      return one.value;
    }).sort(function (x, y) {
      return x - y;
    });
    note(taken.every(function (one) {
      return one.ok;
    }) && values.join(',') === Array.from({ length: 50 }, function (_, i) {
      return i + 1;
    }).join(','),
         'N1. fifty concurrent takes in memory are 1..50, once each',
         values.join(','));
    // A SHARED STORE: the driver's conditional upsert, one row, answered
    // after a random delay so the two callers' requests interleave.
    const rows = new Map();
    const shared = {
      claimOnce: function () {
        return Promise.resolve({ claimed: true });
      },
      advanceCounter: function (scope, realm, key, value) {
        return new Promise(function (resolve) {
          setTimeout(function () {
            const id = scope + ' ' + realm + ' ' + key;
            const now = rows.has(id) ? rows.get(id) : null;
            if (now === null || now < value) {
              rows.set(id, value);
              resolve({ advanced: true, highest: value });
            } else {
              resolve({ advanced: false, highest: now });
            }
          }, require('crypto').randomInt(5));
        });
      }
    };
    const persistence = require(ROOT + '/persistence/persistence');
    const realStore = persistence.clusterStore;
    persistence.clusterStore = function () {
      return shared;
    };
    try {
      const nodeA = Array.from({ length: 20 }, function () {
        return counters.next({ scope: 'test.shared', key: 'k', realm: '' });
      });
      const nodeB = Array.from({ length: 20 }, function () {
        return counters.next({ scope: 'test.shared', key: 'k', realm: '' });
      });
      const both = await Promise.all(nodeA.concat(nodeB));
      const got = both.map(function (one) {
        return one.value;
      }).sort(function (x, y) {
        return x - y;
      });
      note(both.every(function (one) {
        return one.ok;
      }) && got.join(',') === Array.from({ length: 40 }, function (_, i) {
        return i + 1;
      }).join(','),
           'N1. over a shared store, forty concurrent takes from two ' +
           'callers are forty distinct numbers, 1..40: never reused',
           got.join(','));
      const floored = await counters.next({ scope: 'test.floor', key: 'k',
                                            realm: '', floor: 100 });
      const behind = await counters.next({ scope: 'test.floor', key: 'k',
                                           realm: '', floor: 3 });
      note(floored.ok && floored.value === 101 && behind.ok &&
           behind.value === 102,
           'N1. a floor is honoured, and a lower floor than the stored ' +
           'value still takes the number above the stored one',
           JSON.stringify({ floored: floored, behind: behind }));
    } finally {
      persistence.clusterStore = realStore;
    }

    // -----------------------------------------------------------------
    // N2. THE GLOBAL TIER.
    // -----------------------------------------------------------------
    note(tiers.counterTierOf('xacml.policy-revision') === 'global' &&
         tiers.claimTierOf('xacml.policy-revision') === 'global' &&
         tiers.counterTierOf('authn.webauthn-sign-count') === 'cell',
         'N2. the revision\'s counter and claim are the global tier\'s; a ' +
         'credential\'s counter stays the cell\'s');

    // -----------------------------------------------------------------
    // P1. THE PULL SCOPED TO AN APPLICATION.
    // -----------------------------------------------------------------
    const PepRegistry = registry.PepRegistry;
    const scoped = new PepRegistry(Object.assign(PepRegistry.defaultDeps(), {
      enforcesFga: function () {
        return false;
      }
    })).boundPull('app-x');
    note(scoped.policies.length > 0 && scoped.policies.every(function (one) {
      return typeof one.revision === 'number' &&
        one.revision === revisionOf(one.name);
    }),
         'P1. every row of a scoped pull carries its own revision',
         JSON.stringify(scoped.policies.map(function (one) {
           return [one.name, one.revision];
         })));

    // -----------------------------------------------------------------
    // H1. THE HEARTBEAT'S policyRevision.
    // -----------------------------------------------------------------
    const bad = ['5', -1, 1.5, Math.pow(2, 53), {}];
    const good = [0, 7, null, undefined];
    note(bad.every(function (value) {
      return /policyRevision/.test(
        String(PepRegistry.reportProblem({ policyRevision: value })));
    }) && good.every(function (value) {
      return PepRegistry.reportProblem({ policyRevision: value }) === null;
    }),
         'H1. policyRevision is a non-negative safe integer or null; a ' +
         'string, a negative, a fraction, 2^53 or an object is a problem');
    const peps = new Map();
    registry.setDirectory({
      allPeps: function () {
        return Array.from(peps.entries()).map(function (pair) {
          return { name: pair[0], dn: 'cn=' + pair[0] + ',ou=peps',
                   attributes: pair[1] };
        });
      },
      writePep: function (name, attributes) {
        peps.set(name, lower(attributes));
        return true;
      },
      deletePep: function (name) {
        return peps.delete(name);
      },
      certificateIdentity: function () {
        return { dn: '', commonName: '', subject: '' };
      }
    });
    ['pep-1', 'pep-2'].forEach(function (name) {
      registry.register({ name: name, identity: 'cn=' + name,
        certificateSubject: 'CN=' + name, thumbprint: 't',
        authenticated: true, notifyUrl: 'https://' + name + '.example/n',
        bias: 'deny-biased', resource: 'r', version: 'v1' });
    });
    const now = store.revision();
    const token = registry.syncToken();
    const refused = registry.heartbeat('pep-1', { syncToken: token,
                                                  policyRevision: '7' });
    note(!refused.ok && refused.status === HttpStatus.BAD_REQUEST &&
         /policyRevision/.test(refused.why),
         'H1. a heartbeat whose policyRevision is not an integer is 400 ' +
         '(STS-XACML-0331) and records nothing', JSON.stringify(refused));
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: now });
    const atCurrent = registry.read('pep-1');
    note(atCurrent.policyRevision === now && atCurrent.current === true,
         'H1. the current token and the current revision: current',
         JSON.stringify({ held: atCurrent.policyRevision, now: now }));
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: now - 1 });
    const behindRow = registry.read('pep-1');
    note(behindRow.policyRevision === now - 1 && behindRow.current === false,
         'H1. the current token and a revision behind the repository\'s: ' +
         'NOT current', JSON.stringify({ held: behindRow.policyRevision }));
    registry.heartbeat('pep-1', { syncToken: token });
    note(registry.read('pep-1').policyRevision === now - 1,
         'H1. a heartbeat with no policyRevision keeps the one held');
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: null });
    const cleared = registry.read('pep-1');
    note(cleared.policyRevision === null && cleared.current === true,
         'H1. null clears it, and the PEP is current by its token alone');
    registry.heartbeat('pep-2', { syncToken: token });
    const old = registry.read('pep-2');
    note(old.policyRevision === null && old.current === true,
         'H1. a PEP that never reports a revision is current by its token ' +
         'alone, as before');
    registry.heartbeat('pep-2', { syncToken: 'stale', policyRevision: now });
    note(registry.read('pep-2').current === false,
         'H1. the revision never makes up for a token that is not current');
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
  }).then(function () {
    nodeFs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const root = path.join(__dirname, '..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-policy-rev-'));
  const out = path.join(dir, 'findings.json');
  try {
    const env = {};
    Object.keys(process.env).forEach(function (key) {
      if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
        env[key] = process.env[key];
      }
    });
    Object.assign(env, { REV_OUT: out, REV_ROOT: root, LOG_LEVEL: 'fatal',
                         STS_LOG_LEVEL: 'fatal' });
    const result = childProcess.spawnSync(process.execPath,
      ['-e', 'const HttpStatus = require(' +
        JSON.stringify(require('path').join(__dirname, '..',
          'common', 'http_status')) +
        ');\n(' + child.toString() + ')()'], {
        cwd: root, env: env, encoding: 'utf8', timeout: 120000,
        maxBuffer: 64 * 1024 * 1024 });
    let findings = null;
    try {
      findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      // The child died before writing a report; said below with its status.
      findings = null;
    }
    if (t.check(Array.isArray(findings),
                'the child process reported its findings',
                'status=' + result.status + ' ' +
                String(result.stderr || '').slice(-2000))) {
      findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      // A temporary directory left behind is not a failed assertion.
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xacml_policy_revisions',
  describe: 'the XACML policy repository\'s server-assigned revisions: ' +
            'every change numbered once from a shared monotonic counter, ' +
            'the backfill, a deletion, an out-of-band edit, a restart, the ' +
            'scoped pull\'s rows and the heartbeat\'s policyRevision (#2352)',
  run: run
};
