// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: counters_monitors_nodes.js
//
// ===========================================================================
// COUNTERS, CACHES AND MONITORS WRITTEN AT TWO NODES (#2903, #1590 group 3).
//
// What the group-3 audit found that the earlier fixes left: rows read,
// changed and written back whole at one node while another node did the
// same, and a limit each node counted in buckets of its own. Two instances
// of a module, each with stores of its own, stand for the nodes; a row
// reaches the other node through its store's `mergeRow`, as `mergeOnApply`
// applies it. A stub store with postgres's `countWindow` semantics (one
// row, one atomic increment) stands for the windows every node shares.
//
//   A  passkey clients: a success at one node and a failure at the other on
//      a copy from before it: the cleared client is not learned again; two
//      nodes' failures from different people both count; a clear is not
//      undone; the merge is the same in either order and settled after one;
//      the store is declared with it; any grouping of several copies, in
//      any order, merges to one row, a learning made on a copy that missed
//      a clear included (#2929's review)
//   B  the OpenID Provider Command register and `metadata`: the later
//      recorded answer stands whichever arrives last; both stores declare it
//   C  the two monitor lists (`saml2.mdqRefusals`, `federation.unmapped`):
//      no name and no refusal lost; both declare the merge
//   D  the opaque-access-token miss limit at the doors that can wait: a
//      guesser's misses spread over two nodes are refused at the limit,
//      where the per-node count lets them through; the resource doors'
//      synchronous count reaches the shared window too (D4), and a flood
//      against a store that never answers asks it a bounded number of
//      times (D5, #2935)
//   E  the Android recheck mark: moved again once the directory has
//      committed what it held when the key was registered, and not before
//   F  the emailed factor's failures: two nodes' wrong codes, each on its
//      own copy of the entry, both count; a success clears the window; a
//      person made again under a deleted one's name starts at none
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'counters_monitors_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const CommonProperties = require('../common/properties');
const realms = require('../common/realms');
const config = require('../common/config');
const persistence = require('../persistence/persistence');
const websecurity = require('../common/websecurity');
const passkeyClients = require('../common/passkey_clients');
const providerCommands = require('../oauth-oidc/provider_commands');
const spMetadata = require('../saml/sp_metadata');
const federation = require('../federation/federation');
const opaque = require('../oauth-oidc/opaque_access_token');
const attestationRevocation = require('../common/attestation_revocation');
const mailFactor = require('../common/mail_factor');

const { PasskeyClients } = passkeyClients;
const { ProviderCommands } = providerCommands;
const { SpMetadata } = spMetadata;
const { AttestationRevocation } = attestationRevocation;
const { MailFactor } = mailFactor;

function canon(v) {
  log.debug("Entering canon().");
  log.debug("Leaving canon().");
  return JSON.stringify(v, function (_k, x) {
    if (x && typeof x === 'object' && !Array.isArray(x)) {
      const sorted = {};
      Object.keys(x).sort().forEach(function (k) {
        sorted[k] = x[k];
      });
      return sorted;
    }
    return x;
  });
}

function copy(v) {
  log.debug("Entering copy().");
  log.debug("Leaving copy().");
  return v === undefined || v === null ? null : JSON.parse(JSON.stringify(v));
}

// A seeded generator, so a failure is the same failure next time.
function seeded(seed) {
  log.debug("Entering seeded().");
  let x = seed >>> 0;
  log.debug("Leaving seeded().");
  return function (n) {
    x = (x * 1103515245 + 12345) >>> 0;
    return (x >>> 8) % n;
  };
}

// Whether a store is declared with a merge applied on arrival.
function declaresMerge(name) {
  log.debug("Entering declaresMerge().");
  const handle = realms.handleFor(name);
  log.debug("Leaving declaresMerge().");
  return !!handle && typeof handle.mergeRow === 'function' &&
    handle.mergeOnApply === true;
}

// Commutative, idempotent and associative on the rows given, for `merge`.
function lawful(merge, rows) {
  log.debug("Entering lawful().");
  const problems = [];
  for (let i = 0; i < rows.length; i++) {
    for (let j = 0; j < rows.length; j++) {
      const ab = merge(copy(rows[i]), copy(rows[j]));
      const ba = merge(copy(rows[j]), copy(rows[i]));
      if (canon(ab) !== canon(ba)) {
        problems.push('order ' + i + ',' + j);
      }
      if (canon(merge(copy(ab), copy(rows[j]))) !== canon(ab)) {
        problems.push('settled ' + i + ',' + j);
      }
      for (let k = 0; k < rows.length; k++) {
        const left = merge(copy(ab), copy(rows[k]));
        const right = merge(copy(rows[i]),
                            merge(copy(rows[j]), copy(rows[k])));
        if (canon(left) !== canon(right)) {
          problems.push('grouping ' + i + ',' + j + ',' + k);
        }
      }
    }
  }
  log.debug("Leaving lawful(). " + problems.length);
  return problems;
}

// One grouping of several copies, chosen by `pick`: the copies shuffled,
// split at a random point, each half grouped the same way, and the two
// halves merged in a random order.
function grouped(merge, rows, pick) {
  log.debug("Entering grouped().");
  const shuffled = rows.slice();
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = pick(i + 1);
    const was = shuffled[i];
    shuffled[i] = shuffled[j];
    shuffled[j] = was;
  }
  const fold = function (list) {
    if (list.length === 1) {
      return copy(list[0]);
    }
    const at = 1 + pick(list.length - 1);
    const left = fold(list.slice(0, at));
    const right = fold(list.slice(at));
    return pick(2) ? merge(left, right) : merge(right, left);
  };
  const out = fold(shuffled);
  log.debug("Leaving grouped().");
  return out;
}

// A passkey client's row as a node may hold it, drawn by `pick`: a few
// failures, a clear or none, and a learning made on a copy that had seen
// that clear or one that had not.
function passkeyRow(pick) {
  log.debug("Entering passkeyRow().");
  const failures = [];
  const many = pick(5);
  for (let j = 0; j < many; j++) {
    failures.push({ at: 1000 + pick(50), who: 'w' + pick(4) });
  }
  failures.sort(function (x, y) {
    return x.at - y.at;
  });
  const clearedAt = pick(3) ? 0 : 1000 + pick(50);
  const learnedAt = pick(2) ? 1000 + pick(50) : 0;
  log.debug("Leaving passkeyRow().");
  return { failures: failures,
    firstAt: failures.length ? failures[0].at : 0,
    lastAt: 1000 + pick(60), learnedAt: learnedAt,
    learnedFailures: learnedAt ? 2 + pick(3) : 0,
    learnedSince: learnedAt && pick(2) ? clearedAt : 0,
    clearedAt: clearedAt };
}

// ---------------------------------------------------------------------------
// A. Passkey clients.
// ---------------------------------------------------------------------------
const CLIENT = 'Firefox 144 on Linux';

function passkeyNode(clock) {
  log.debug("Entering passkeyNode().");
  const store = realms.map();
  const clients = new PasskeyClients(Object.assign(
    PasskeyClients.defaultDeps(), {
      store: store,
      now: function () {
        return clock.ms;
      }
    }));
  log.debug("Leaving passkeyNode().");
  return { clients: clients, store: store };
}

function failedAt(n, who) {
  log.debug("Entering failedAt().");
  log.debug("Leaving failedAt().");
  return n.clients.observe({ ceremony: 'registration', outcome: 'refused',
    clientError: 'NotSupportedError', offered: ['ML-DSA-65'],
    client: CLIENT, username: who });
}

function succeededAt(n) {
  log.debug("Entering succeededAt().");
  log.debug("Leaving succeededAt().");
  return n.clients.observe({ ceremony: 'registration', outcome: 'success',
    offered: ['ML-DSA-65'], client: CLIENT, username: 'anybody' });
}

// Each node's row arrives at the other.
function exchange(a, b, merge, key) {
  log.debug("Entering exchange().");
  const atA = copy(a.store.get(key));
  const atB = copy(b.store.get(key));
  a.store.set(key, merge(atA, atB));
  b.store.set(key, merge(atB, atA));
  log.debug("Leaving exchange().");
}

function sectionA(t) {
  log.debug("Entering sectionA().");
  config.setOverride('webauthn.clientLearning', true);
  config.setOverride('webauthn.clientLearningFailures', 2);
  try {
    // A1: one failure everywhere; a success at A, a failure from somebody
    // else at B on its copy from before the success.
    const clock = { ms: Date.now() };
    const a = passkeyNode(clock);
    const b = passkeyNode(clock);
    failedAt(a, 'pk-one');
    exchange(a, b, PasskeyClients.mergeEntry, CLIENT);
    clock.ms += 10;
    const cleared = succeededAt(a);
    clock.ms += 10;
    const atB = failedAt(b, 'pk-two');
    exchange(a, b, PasskeyClients.mergeEntry, CLIENT);
    t.check(cleared === 'cleared' && atB === 'learned' &&
            !a.clients.learnedFor(CLIENT) && !b.clients.learnedFor(CLIENT) &&
            canon(a.store.get(CLIENT)) === canon(b.store.get(CLIENT)) &&
            a.store.get(CLIENT).failures.length === 1,
            'A1. a success at one node is not undone by a failure counted ' +
            'at the other on a copy from before it: the client is not ' +
            'learned, and only the later failure counts',
            canon([cleared, atB, a.store.get(CLIENT)]));

    // A2: two people's failures, one at each node, from nothing.
    const c = passkeyNode(clock);
    const d = passkeyNode(clock);
    failedAt(c, 'pk-three');
    failedAt(d, 'pk-four');
    exchange(c, d, PasskeyClients.mergeEntry, CLIENT);
    t.check(c.store.get(CLIENT).failures.length === 2 &&
            canon(c.store.get(CLIENT)) === canon(d.store.get(CLIENT)),
            'A2. two nodes\' failures from different people both count',
            canon(c.store.get(CLIENT)));

    // A3: a learned client cleared by an administrator at one node; the
    // other node's next failure on its old copy does not learn it back.
    const e = passkeyNode(clock);
    const f = passkeyNode(clock);
    failedAt(e, 'pk-five');
    failedAt(e, 'pk-six');
    exchange(e, f, PasskeyClients.mergeEntry, CLIENT);
    const learnt = e.clients.learnedFor(CLIENT);
    clock.ms += 10;
    const act = e.clients.act('clear-passkey-client', { client: CLIENT });
    clock.ms += 10;
    failedAt(f, 'pk-seven');
    exchange(e, f, PasskeyClients.mergeEntry, CLIENT);
    const view = e.clients.view({});
    t.check(learnt && act.ok && !e.clients.learnedFor(CLIENT) &&
            !f.clients.learnedFor(CLIENT) && view.paging.total === 1 &&
            view.rows[0].failures === 1,
            'A3. a clear is not undone by the other node\'s older copy',
            canon([act, view.rows]));

    // A4: a cleared row is listed nowhere, and the sweep removes it once
    // the window has passed it.
    const g = passkeyNode(clock);
    failedAt(g, 'pk-eight');
    succeededAt(g);
    const listedAfter = g.clients.view({}).paging.total;
    clock.ms += 2200 * 60 * 60 * 1000;
    const swept = g.clients.sweep();
    t.check(listedAfter === 0 && swept.removed === 1 &&
            !g.store.has(CLIENT),
            'A4. a cleared row is not listed, and the sweep removes it once ' +
            'the window has passed it', canon(swept));

    // A5: the merge is lawful over a seeded set of rows, and declared.
    const pick = seeded(2903);
    const rows = [];
    for (let i = 0; i < 6; i++) {
      rows.push(passkeyRow(pick));
    }
    // The review's case (#2929): a learned on failures a clear at c
    // removed, and later failures at b. Merged (a+c)+b it lost its
    // learning and a+(c+b) kept it.
    const learnedStale = { failures: [{ at: 50, who: 'p1' },
                                      { at: 60, who: 'p2' },
                                      { at: 70, who: 'p3' }],
      firstAt: 50, lastAt: 110, learnedAt: 110, learnedFailures: 3,
      learnedSince: 0, clearedAt: 0 };
    const clearedLater = { failures: [], firstAt: 0, lastAt: 100,
      learnedAt: 0, learnedFailures: 0, learnedSince: 0, clearedAt: 100 };
    const failedAfter = { failures: [{ at: 120, who: 'p4' },
                                     { at: 130, who: 'p5' },
                                     { at: 140, who: 'p6' }],
      firstAt: 120, lastAt: 140, learnedAt: 0, learnedFailures: 0,
      learnedSince: 0, clearedAt: 0 };
    const m = PasskeyClients.mergeEntry;
    const caseLeft = m(m(copy(learnedStale), copy(clearedLater)),
                       copy(failedAfter));
    const caseRight = m(copy(learnedStale),
                        m(copy(clearedLater), copy(failedAfter)));
    const problems = lawful(m, rows.concat([learnedStale, clearedLater,
                                            failedAfter]));
    // Many groupings and orders of a few copies at a time: every one
    // merges to the same row.
    const groupings = [];
    for (let trial = 0; trial < 300 && groupings.length < 5; trial++) {
      const copies = [];
      const count = 3 + pick(3);
      for (let i = 0; i < count; i++) {
        copies.push(passkeyRow(pick));
      }
      const first = canon(grouped(m, copies, pick));
      for (let g = 0; g < 12; g++) {
        const other = canon(grouped(m, copies, pick));
        if (other !== first) {
          groupings.push({ copies: copies, first: first, other: other });
          break;
        }
      }
    }
    t.check(problems.length === 0 && groupings.length === 0 &&
            canon(caseLeft) === canon(caseRight) && !caseLeft.learnedAt &&
            caseLeft.failures.length === 3 &&
            declaresMerge('passkey_clients.learned'),
            'A5. the merge is the same in either order and any grouping ' +
            '(a learning made on a copy that missed a clear included, and ' +
            '300 random groupings of three to five copies), settled after ' +
            'one, and the store declares it',
            canon({ problems: problems.slice(0, 5),
                    groupings: groupings.slice(0, 1),
                    left: caseLeft, right: caseRight }));
  } finally {
    config.clearOverride('webauthn.clientLearning');
    config.clearOverride('webauthn.clientLearningFailures');
  }
  log.debug("Leaving sectionA().");
}

// ---------------------------------------------------------------------------
// B. The OpenID Provider Command register and what a client supports.
// ---------------------------------------------------------------------------
function sectionB(t) {
  log.debug("Entering sectionB().");
  const older = { clientId: 'c1', sub: 's1', state: 'active',
                  lastCommand: 'activate', updatedAt: 1000 };
  const newer = { clientId: 'c1', sub: 's1', state: 'suspended',
                  lastCommand: 'suspend', updatedAt: 2000 };
  const twin = Object.assign({}, newer, { lastCommand: 'audit' });
  const merge = function (x, y) {
    return ProviderCommands.laterRow(x, y, 'updatedAt');
  };
  t.check(merge(older, newer).state === 'suspended' &&
          merge(newer, older).state === 'suspended' &&
          canon(merge(newer, twin)) === canon(merge(twin, newer)) &&
          lawful(merge, [older, newer, twin]).length === 0,
          'B1. the later recorded account state stands whichever copy ' +
          'arrives last, and a tie is broken the same at every node',
          canon(merge(older, newer)));
  const metaMerge = function (x, y) {
    return ProviderCommands.laterRow(x, y, 'learnedAt');
  };
  const firstAsk = { clientId: 'c1', commandsSupported: ['activate'],
                     learnedAt: 1000 };
  const secondAsk = { clientId: 'c1',
                      commandsSupported: ['activate', 'suspend'],
                      learnedAt: 2000 };
  t.check(metaMerge(secondAsk, firstAsk).commandsSupported.length === 2 &&
          metaMerge(firstAsk, secondAsk).commandsSupported.length === 2 &&
          declaresMerge('oauth2.commandAccounts') &&
          declaresMerge('oauth2.commandMetadata'),
          'B2. a client\'s older metadata answer committing last does not ' +
          'stand, and both stores declare the merge');
  log.debug("Leaving sectionB().");
}

// ---------------------------------------------------------------------------
// C. The two monitor lists.
// ---------------------------------------------------------------------------
function sectionC(t) {
  log.debug("Entering sectionC().");
  const seen = { realm: '', entityId: 'https://sp.example', errorCode: 'X1',
                 why: 'first', firstAt: '2026-12-17T10:00:00.000Z',
                 lastAt: '2026-12-17T10:00:00.000Z', count: 1 };
  const atA = Object.assign({}, seen, { why: 'second at A',
    lastAt: '2026-12-17T10:01:00.000Z', count: 2 });
  const atB = Object.assign({}, seen, { errorCode: 'X2', why: 'second at B',
    lastAt: '2026-12-17T10:02:00.000Z', count: 2 });
  const merged = SpMetadata.mergeRefusal(atA, atB);
  t.check(merged.why === 'second at B' && merged.errorCode === 'X2' &&
          merged.count === 2 && merged.firstAt === seen.firstAt &&
          lawful(SpMetadata.mergeRefusal, [seen, atA, atB]).length === 0 &&
          declaresMerge('saml2.mdqRefusals'),
          'C1. an entityID refused at two nodes keeps the later reason, the ' +
          'first refusal and the count, and the store declares the merge',
          canon(merged));
  const namesA = { names: {
    given: { name: 'given', refused: '', first: 10, last: 30 },
    nick: { name: 'nick', refused: '', first: 15, last: 15 } } };
  const namesB = { names: {
    given: { name: 'given', refused: 'policy', first: 20, last: 40 },
    title: { name: 'title', refused: '', first: 25, last: 25 } } };
  const both = federation.mergeUnmapped(namesA, namesB);
  t.check(Object.keys(both.names).sort().join() === 'given,nick,title' &&
          both.names.given.refused === 'policy' &&
          both.names.given.first === 10 &&
          lawful(federation.mergeUnmapped, [namesA, namesB,
            { names: {} }]).length === 0 &&
          declaresMerge('federation.unmapped'),
          'C2. names a partner sent, recorded at two nodes, are all kept, ' +
          'each as seen last, and the store declares the merge',
          canon(both));
  log.debug("Leaving sectionC().");
}

// ---------------------------------------------------------------------------
// D. The opaque-access-token miss limit, shared.
// ---------------------------------------------------------------------------
function windowStore() {
  log.debug("Entering windowStore().");
  const windows = new Map();
  const later = function (fn) {
    return new Promise(function (resolve) {
      setImmediate(function () {
        resolve(fn());
      });
    });
  };
  log.debug("Leaving windowStore().");
  return {
    countWindow: function (scope, realm, key, windowMs) {
      return later(function () {
        const k = scope + ' ' + realm + ' ' + key;
        const now = Date.now();
        const row = windows.get(k);
        if (!row || row.endsAt <= now) {
          windows.set(k, { count: 1, endsAt: now + windowMs });
          return { count: 1, remainingMs: windowMs };
        }
        row.count += 1;
        return { count: row.count, remainingMs: row.endsAt - now };
      });
    },
    peekWindow: function (scope, realm, key) {
      return later(function () {
        const row = windows.get(scope + ' ' + realm + ' ' + key);
        return row ? { count: row.count, remainingMs: row.endsAt - Date.now() }
          : { count: 0, remainingMs: 0 };
      });
    },
    clearWindow: function (scope, realm, key) {
      return later(function () {
        return windows.delete(scope + ' ' + realm + ' ' + key);
      });
    },
    windows: windows
  };
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  const req = { socket: { remoteAddress: '203.0.113.77' }, headers: {} };
  const original = persistence.clusterStore;
  config.setOverride('oauth2.accessTokenFormat', 'opaque');
  config.setOverride('security.rateLimitPerAddress', 2);
  try {
    // The control: per node, a guesser who moves to the other node after
    // two misses is not refused.
    websecurity.reset();
    const perNode = [opaque.noteMiss(req), opaque.noteMiss(req)];
    websecurity.reset();
    perNode.push(opaque.noteMiss(req));
    // Shared: the same three misses, the buckets of "another node" between.
    persistence.clusterStore = function () {
      return shared;
    };
    const shared = windowStore();
    websecurity.reset();
    const spread = [await opaque.noteMissShared(req),
                    await opaque.noteMissShared(req)];
    websecurity.reset();
    spread.push(await opaque.noteMissShared(req));
    t.check(perNode[2] === null && spread[0] === null &&
            spread[1] === null && !!spread[2] &&
            Number(spread[2].retryAfterS) >= 1,
            'D1. misses spread over two nodes are refused at the limit ' +
            'where the windows are shared; counted per node they were not',
            canon({ perNode: perNode, spread: spread }));
    // A burst at once: exactly the limit gets through.
    websecurity.reset();
    shared.windows.clear();
    const burst = await Promise.all([0, 1, 2, 3, 4].map(function () {
      return opaque.noteMissShared(req);
    }));
    t.check(burst.filter(function (one) {
      return one === null;
    }).length === 2,
            'D2. five concurrent misses: exactly two are let through',
            canon(burst));
    // D4 (#2935): the RESOURCE doors' synchronous noteMiss() counts in the
    // shared window too. Its answer is this process's bucket, raised by the
    // shared count when the cluster is past the limit, so a second node
    // lets through only the miss it answered before its first shared count
    // came back; counted per node (D1's control) it let the limit through.
    const settled = function () {
      return new Promise(function (resolve) {
        setImmediate(function () {
          setImmediate(resolve);
        });
      });
    };
    websecurity.reset();
    shared.windows.clear();
    const atA = [opaque.noteMiss(req)];
    await settled();
    atA.push(opaque.noteMiss(req));
    await settled();
    websecurity.reset();
    const atB = [opaque.noteMiss(req)];
    await settled();
    atB.push(opaque.noteMiss(req));
    await settled();
    t.check(atA[0] === null && atA[1] === null && atB[0] === null &&
            !!atB[1] && Number(atB[1].retryAfterS) >= 1,
            'D4. the synchronous noteMiss() of a resource door counts in ' +
            'the shared window: after two misses at one node, the other ' +
            'node answers the one miss before its shared count returns ' +
            'and refuses the next (per node it allowed two)',
            canon({ atA: atA, atB: atB }));
    // D5 (#2935, the review): what a flood asks of the store is bounded. A
    // store that never answers, a thousand misses from one address and one
    // from each of a hundred more: at most one count in flight per bucket,
    // and at most SHARED_COUNTS_IN_FLIGHT buckets at once.
    let calls = 0;
    const stalled = {
      countWindow: function () {
        calls += 1;
        return new Promise(function () {});
      },
      peekWindow: function () {
        return new Promise(function () {});
      },
      clearWindow: function () {
        return Promise.resolve(true);
      }
    };
    persistence.clusterStore = function () {
      return stalled;
    };
    websecurity.reset();
    const before = websecurity.sharedCountsHeld();
    for (let i = 0; i < 1000; i += 1) {
      opaque.noteMiss(req);
    }
    await settled();
    const oneAddress = { calls: calls,
                         held: websecurity.sharedCountsHeld() };
    for (let i = 0; i < 100; i += 1) {
      opaque.noteMiss({ socket: { remoteAddress: '198.51.100.' + i },
                        headers: {} });
    }
    await settled();
    const many = { calls: calls, held: websecurity.sharedCountsHeld() };
    t.check(oneAddress.calls === 1 &&
            many.calls === CommonProperties.SHARED_COUNTS_IN_FLIGHT -
              before.inFlight &&
            many.held.inFlight === CommonProperties.SHARED_COUNTS_IN_FLIGHT &&
            many.held.skipped - before.skipped === 100 - many.calls + 1,
            'D5. a flood with a store that never answers: one count in ' +
            'flight for a thousand misses from one address, and at most ' +
            'SHARED_COUNTS_IN_FLIGHT buckets at once for a hundred more',
            canon({ before: before, oneAddress: oneAddress, many: many }));
    persistence.clusterStore = function () {
      return null;
    };
    websecurity.reset();
    const unshared = await opaque.noteMissShared(req);
    config.clearOverride('oauth2.accessTokenFormat');
    const notIssuing = await opaque.noteMissShared(req);
    t.check(unshared === null && notIssuing === null,
            'D3. with no shared store it is this process\'s count, and a ' +
            'realm that issues no opaque tokens counts nothing');
  } finally {
    persistence.clusterStore = original;
    config.clearOverride('oauth2.accessTokenFormat');
    config.clearOverride('security.rateLimitPerAddress');
    websecurity.reset();
  }
  log.debug("Leaving sectionD().");
}

// ---------------------------------------------------------------------------
// E. The Android recheck mark.
// ---------------------------------------------------------------------------
async function sectionE(t) {
  log.debug("Entering sectionE().");
  const state = new Map();
  let marks = 0;
  let release = null;
  const committed = new Promise(function (resolve) {
    release = resolve;
  });
  let deferred = [];
  const revocation = new AttestationRevocation(Object.assign(
    AttestationRevocation.defaultDeps(), {
      state: function () {
        return state;
      },
      newMark: function () {
        marks += 1;
        return 'mark-' + marks;
      },
      directoryCommitted: function () {
        return committed;
      },
      afterCommit: function (fn) {
        deferred.push(fn);
        return true;
      }
    }));
  const done = revocation.noteRegistration('the test');
  const first = (state.get('registered') || {}).mark;
  // The unit commits: the wait for the directory begins.
  const toRun = deferred;
  deferred = [];
  toRun.forEach(function (fn) {
    fn();
  });
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  const beforeCommit = (state.get('registered') || {}).mark;
  release();
  await done;
  const after = (state.get('registered') || {}).mark;
  t.check(first === 'mark-1' && beforeCommit === 'mark-1' &&
          after === 'mark-2',
          'E1. a registration moves the mark at once, and again only once ' +
          'the directory has committed what it held, so no recheck can ' +
          'cover the second mark without the key',
          canon([first, beforeCommit, after]));
  // A registration whose unit rolled back: the second mark never comes.
  const rolled = new AttestationRevocation(Object.assign(
    AttestationRevocation.defaultDeps(), {
      state: function () {
        return state;
      },
      newMark: function () {
        marks += 1;
        return 'mark-' + marks;
      },
      directoryCommitted: function () {
        return Promise.resolve();
      },
      afterCommit: function () {
        return true;
      }
    }));
  rolled.noteRegistration('rolled back');
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  t.check((state.get('registered') || {}).mark === 'mark-3' && marks === 3,
          'E2. a registration rolled back moves the mark once, never twice',
          canon(state.get('registered')));
  log.debug("Leaving sectionE().");
}

// ---------------------------------------------------------------------------
// F. The emailed factor's failures.
// ---------------------------------------------------------------------------
function mailNode(counters, uuid) {
  log.debug("Entering mailNode().");
  const entry = { failures: 0, writes: [] };
  const factor = new MailFactor(Object.assign(MailFactor.defaultDeps(), {
    authnPolicy: { allows: function () {
      return true;
    }, active: function () {
      return true;
    }, emailSettings: function () {
      return { failureLimit: 100, ttlS: 600, attempts: 5, resendS: 30,
               maxSends: 5 };
    } },
    counters: function () {
      return counters;
    },
    realmId: function () {
      return 'default';
    }
  }));
  // The entry as this node holds it, and every write to it. Its
  // `entryUUID` is what the shared window is keyed by.
  factor.entryOf = function () {
    return { uuid: uuid || 'mf-amy-uuid', mail: '', verified: '',
             factor: 'code', failures: String(entry.failures) };
  };
  factor.status = function () {
    return { failures: entry.failures, optedIn: 'code', verified: true };
  };
  factor.write = function (_username, name, value) {
    entry.writes.push(name + '=' + value);
    if (name === 'stsMailFactorFailures') {
      entry.failures = Number(value) || 0;
    }
    return true;
  };
  log.debug("Leaving mailNode().");
  return { factor: factor, entry: entry };
}

function windowCounters(store) {
  log.debug("Entering windowCounters().");
  log.debug("Leaving windowCounters().");
  return {
    sharesWindows: function () {
      return true;
    },
    countInWindow: function (o) {
      return store.countWindow(o.scope, o.realm, o.key, o.windowMs)
        .then(function (a) {
          return { ok: true, count: a.count, remainingMs: a.remainingMs };
        });
    },
    clearWindow: function (o) {
      return store.clearWindow(o.scope, o.realm, o.key).then(function () {
        return { ok: true };
      });
    }
  };
}

async function sectionF(t) {
  log.debug("Entering sectionF().");
  const store = windowStore();
  const counters = windowCounters(store);
  const a = mailNode(counters);
  const b = mailNode(counters);
  // Both nodes hold the entry at 0; a wrong code at each, at once.
  const both = await Promise.all([a.factor.noteFailureShared('mf-amy'),
                                  b.factor.noteFailureShared('mf-amy')]);
  const counts = both.map(function (one) {
    return one.failures;
  }).sort();
  // A third at A, whose copy still says 1.
  const third = await a.factor.noteFailureShared('mf-amy');
  t.check(counts.join() === '1,2' && third.failures === 3,
          'F1. two nodes\' wrong codes on their own copies of the entry ' +
          'both count, and the next one counts from both',
          canon({ counts: counts, third: third }));
  a.factor.noteSuccess('mf-amy');
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  b.entry.failures = 0;
  const fresh = await b.factor.noteFailureShared('mf-amy');
  t.check(a.entry.failures === 0 && fresh.failures === 1 &&
          store.windows.size === 1,
          'F2. a success clears the shared window with the entry, so the ' +
          'next failure counts from one', canon({ fresh: fresh }));
  // F3: a person deleted after seven wrong codes, and made again under the
  // same name: a new entry, a new `entryUUID`, and none of the failures.
  const gone = mailNode(counters, 'mf-bob-deleted');
  for (let i = 0; i < 7; i++) {
    await gone.factor.noteFailureShared('mf-bob');
  }
  const again = mailNode(counters, 'mf-bob-made-again');
  const firstOfNew = await again.factor.noteFailureShared('mf-bob');
  t.check(gone.entry.failures === 7 && firstOfNew.failures === 1,
          'F3. a person made again under a deleted person\'s name inherits ' +
          'none of their emailed-factor failures',
          canon({ deleted: gone.entry.failures, made: firstOfNew }));
  log.debug("Leaving sectionF().");
}

async function run(t) {
  log.debug("Entering run().");
  sectionA(t);
  sectionB(t);
  sectionC(t);
  await sectionD(t);
  await sectionE(t);
  await sectionF(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'counters_monitors_nodes',
  describe: 'counters, caches and monitors written at two nodes: passkey ' +
            'clients, the provider command register, the monitor lists, ' +
            'the opaque-token miss limit, the Android recheck mark and the ' +
            'emailed factor\'s failures (#2903, #1590)',
  run: run
};
