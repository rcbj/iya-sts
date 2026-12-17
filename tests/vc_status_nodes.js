// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_status_nodes.js
//
// ===========================================================================
// WHAT TWO NODES CHANGE ON ONE CREDENTIAL'S STATUS (#1590).
//
// INVALID is final. Each node holds a copy of the entry, so it is final only
// if their merge (`VcStatus.mergeEntries()`) and the doors both say so.
//
//   A  the merge: the same from either side, settled after one, INVALID
//      whatever the counts and clocks say, another change by its count, rows
//      written before the change, and an index allocated again
//   B  INVALID set at one node while the other changes the entry, in the
//      store, here and in the lists served here
//   C  two changes from one status at once at two nodes: one is made and the
//      other is refused, and a revocation is always made
//   D  a change that is rolled back: a suspension can be made again at
//      another node, a revocation stands
//   E  the claim store cannot be asked: no suspension, and a revocation
//   F  CONCURRENCY: twenty entries set INVALID at one node while the other
//      suspends and reinstates every one
//   G  an index is claimed for every cell
//   H  a change that arrives while the claim is asked is not overwritten
//   I  a credential revoked in the issued register reads INVALID first, and
//      can be neither suspended nor reinstated; revoking it again succeeds
//   J  an entry lasts as long as its credential, in every format, and an
//      index given to two live credentials keeps the revoked one's INVALID
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'vc_status_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'vc_status.entries';
const ASSERTIONS = 24;
const VALID = 0;
const INVALID = 1;
const SUSPENDED = 2;

function text(row) {
  log.debug("Entering text().");
  log.debug("Leaving text().");
  return JSON.stringify(Object.entries(row).sort());
}

function entry(fields) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return Object.assign({ status: VALID, format: 'ldp_vc', configId: 'c',
    artifactKey: '', expiresAt: 9e12, allocatedAt: 1000, changedAt: 0,
    via: '' }, fields);
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const copies = [entry({}), entry({ artifactKey: 'art' }),
    entry({ status: INVALID, changedAt: 50, via: 'a', gen: 1 }),
    entry({ status: INVALID, changedAt: 40, via: 'b', gen: 3 }),
    // The clock of the node that made the later change is behind.
    entry({ status: SUSPENDED, changedAt: 90, via: 'a', gen: 1 }),
    entry({ status: VALID, changedAt: 20, via: 'b', gen: 2 }),
    entry({ status: SUSPENDED, changedAt: 10, via: 'c', gen: 5 }),
    // A node that counts nothing.
    entry({ status: SUSPENDED, changedAt: 95, via: 'old' }),
    entry({ status: VALID, changedAt: 96, via: 'old' }),
    entry({ status: INVALID, changedAt: 97, via: 'old' })];
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      const revoked = a.status === INVALID || b.status === INVALID;
      if (text(merge(b, a)) !== text(ab) || text(merge(ab, a)) !== text(ab) ||
          text(merge(b, ab)) !== text(ab) ||
          (ab.status === INVALID) !== revoked || ab === a || ab === b) {
        bad.push(i + '/' + j);
      }
      copies.forEach(function (c, k) {
        if (text(merge(merge(a, b), c)) !== text(merge(a, merge(b, c)))) {
          bad.push(i + '/' + j + '/' + k);
        }
      });
    });
  });
  t.check(!bad.length, 'A1. the merge is the same in any order, and an ' +
          'INVALID entry stays INVALID', bad.join(' '));
  t.equal([merge(copies[4], copies[5]).status,
           merge(copies[5], copies[6]).status,
           merge(copies[7], copies[8]).status,
           merge(copies[2], copies[3]).via].join(' '),
          [VALID, SUSPENDED, VALID, 'b'].join(' '),
          'A2. the change counted last stands whatever the clocks say, the ' +
          'time decides where nothing is counted, and the first of two ' +
          'revocations says when');
  const again = entry({ allocatedAt: 2000, artifactKey: 'new' });
  const ended = Object.assign({}, copies[2], { expiresAt: 1500 });
  const bare = function (one) {
    const copy = Object.assign({}, one);
    delete copy.earlier;
    return text(copy);
  };
  const revokedUntil = require('../oid4vc/vc_status').VcStatus.revokedUntilOf;
  t.check(bare(merge(again, ended)) === text(again) &&
          bare(merge(ended, again)) === text(again) &&
          revokedUntil(merge(again, ended)) <= again.allocatedAt,
          'A3. an index allocated again after the credential that had it ' +
          'expired has nothing of that one');
  t.equal(merge(copies[1], copies[2]).artifactKey, 'art',
          'A4. the credential an entry is for is not lost to a change made ' +
          'before it was known');
  // J2: three allocations of one index whose lives overlap, in any order.
  const lives = [
    entry({ allocatedAt: 100, expiresAt: 5000, status: INVALID, gen: 1 }),
    entry({ allocatedAt: 100, expiresAt: 6000 }),
    entry({ allocatedAt: 200, expiresAt: 900 }),
    entry({ allocatedAt: 300, expiresAt: 400, status: INVALID, gen: 1 }),
    entry({ allocatedAt: 7000, expiresAt: 9000 }),
    entry({ allocatedAt: 4000, expiresAt: 8000, status: SUSPENDED, gen: 2 })];
  const off = [];
  lives.forEach(function (a, i) {
    lives.forEach(function (b, j) {
      if (text(merge(a, b)) !== text(merge(b, a))) {
        off.push(i + '/' + j);
      }
      lives.forEach(function (c, k) {
        if (text(merge(merge(a, b), c)) !== text(merge(a, merge(b, c)))) {
          off.push(i + '/' + j + '/' + k);
        }
      });
    });
  });
  const shared = merge(lives[0], lives[5]);
  const until = require('../oid4vc/vc_status').VcStatus.revokedUntilOf;
  t.check(!off.length && until(shared) === 5000 &&
          until(merge(merge(lives[0], lives[1]), lives[5])) === 6000 &&
          shared.status === SUSPENDED && until(merge(lives[2], lives[4])) ===
          0 && merge(lives[0], lives[1]).expiresAt === 6000,
          'J2. one index given to two live credentials keeps the revoked ' +
          'one\'s INVALID until it expires, in any order, and an entry ' +
          'keeps its latest expiry', off.join(' ') + ' ' + text(shared));
  log.debug("Leaving sectionA().");
}

// Two instances with entries of their own, over one claim table.
function pair(VcStatus, row) {
  log.debug("Entering pair().");
  log.debug("Leaving pair().");
  return [0, 1].map(function () {
    const entries = new Map([['7', Object.assign({}, row)]]);
    return { entries: entries, status: new VcStatus(Object.assign(
      VcStatus.defaultDeps(), { entries: entries })) };
  });
}

async function settle() {
  log.debug("Entering settle().");
  for (let i = 0; i < 6; i += 1) {
    await new Promise(function (resolve) { setImmediate(resolve); });
  }
  log.debug("Leaving settle().");
}

async function doors(t, VcStatus) {
  log.debug("Entering doors().");
  const persistence = require('../persistence/persistence');
  const claims = require('../cluster/cluster_claims');
  const scope = require('../persistence/write_scope');
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const real = persistence.clusterStore;
  persistence.clusterStore = function () { return shared; };
  claims.reset();
  const within = async function (how, fn) {
    const unit = scope.begin('vc_status_nodes', null);
    const out = await scope.run(unit, fn);
    scope.end(unit, how, 'the test');
    await settle();
    return out;
  };
  try {
    const suspended = entry({ status: SUSPENDED, gen: 1 });
    const cases = [
      [suspended, VALID, VALID, 1], [suspended, VALID, INVALID, null],
      [entry({}), SUSPENDED, SUSPENDED, 1], [entry({}), SUSPENDED, INVALID,
                                             null]];
    for (const [row, one, other, won] of cases) {
      claims.reset();
      const [a, b] = pair(VcStatus, Object.assign({}, row, {
        allocatedAt: Math.floor(Math.random() * 1e12) }));
      const out = await Promise.all([a.status.changeStatus('7', one, 'a'),
                                     b.status.changeStatus('7', other, 'b')]);
      const ends = VcStatus.mergeEntries(a.entries.get('7'),
                                         b.entries.get('7')).status;
      const made = out.filter(function (x) { return x.ok; }).length;
      t.check(won ? made === won && out.some(function (x) {
        return x.reason === 'raced';
      }) && ends === one : out[1].ok && ends === INVALID,
              'C. from ' + row.status + ', ' + one + ' at one node and ' +
              other + ' at the other at once: ' + (won
                ? 'one is made and the other is refused'
                : 'the revocation is made and is what both end with'),
              JSON.stringify({ out: out, ends: ends }));
    }
    const [c, d] = pair(VcStatus, entry({ allocatedAt: 31 }));
    await within('abort', function () {
      return c.status.changeStatus('7', SUSPENDED, 'a');
    });
    const elsewhere = await d.status.changeStatus('7', SUSPENDED, 'b');
    t.check(elsewhere.ok, 'D1. a suspension that is rolled back can be made ' +
            'at another node', JSON.stringify(elsewhere));
    shared.failing = true;
    const [e] = pair(VcStatus, entry({ allocatedAt: 32 }));
    const no = await e.status.changeStatus('7', SUSPENDED, 'a');
    const held = e.entries.get('7').status;
    const yes = await e.status.changeStatus('7', INVALID, 'a');
    shared.failing = false;
    t.check(no.reason === 'store' && held === VALID && yes.ok &&
            e.entries.get('7').status === INVALID,
            'E. with no claim store a suspension is refused and changes ' +
            'nothing, and a revocation is made', JSON.stringify([no, yes]));
    // Over the service's own entries, which a rollback undoes.
    const own = require('../oid4vc/vc_status');
    const made = await allocate(own);
    const kept = await allocate(own);
    await within('abort', function () {
      own.setStatus(kept, SUSPENDED, 'a');
      return own.changeStatus(made, INVALID, 'a');
    });
    t.equal(own.statusOf(made) + ' ' + own.statusOf(kept),
            INVALID + ' ' + VALID,
            'D2. a revocation stands though its operation is rolled back, ' +
            'and a suspension does not');
    await moved(t, VcStatus);
    await register(t, VcStatus);
  } finally {
    persistence.clusterStore = real;
    claims.reset();
  }
  log.debug("Leaving doors().");
}

// H. Another node's reinstatement and suspension arrive while this one asks
// for the claim of the step it saw: it reinstated nothing it had not seen.
async function moved(t, VcStatus) {
  log.debug("Entering moved().");
  const entries = new Map([['7', entry({ status: SUSPENDED, gen: 1 })]]);
  const deps = VcStatus.defaultDeps();
  const status = new VcStatus(Object.assign({}, deps, { entries: entries,
    clusterClaims: Object.assign({}, deps.clusterClaims, {
      claim: async function (opts) {
        entries.set('7', entry({ status: SUSPENDED, gen: 3, via: 'there' }));
        return deps.clusterClaims.claim(opts);
      } }) }));
  const out = await status.changeStatus('7', VALID, 'here');
  t.check(!out.ok && out.reason === 'raced' &&
          entries.get('7').status === SUSPENDED,
          'H. a change that arrives while the claim is asked is not ' +
          'overwritten: the change made on the old copy is refused',
          JSON.stringify([out, entries.get('7')]));
  log.debug("Leaving moved().");
}

// I. Revoked in the issued register, suspended either side of it.
async function register(t, VcStatus) {
  log.debug("Entering register().");
  const entries = new Map([['7', entry({ artifactKey: 'art' })],
    ['8', entry({ artifactKey: 'art8', status: SUSPENDED, gen: 1 })]]);
  const status = new VcStatus(Object.assign(VcStatus.defaultDeps(), {
    entries: entries,
    artifactRevokedByKey: function (key) { return key !== 'live'; } }));
  const suspend = await status.changeStatus('7', SUSPENDED, 'a');
  const reinstate = await status.changeStatus('8', VALID, 'a');
  t.check(!suspend.ok && suspend.reason === 'revoked' && !reinstate.ok &&
          reinstate.reason === 'revoked' && status.statusOf('7') === INVALID &&
          status.statusOf('8') === INVALID,
          'I1. revoked in the register, a credential is INVALID whatever it ' +
          'was suspended, and is neither suspended nor reinstated',
          JSON.stringify([suspend, reinstate]));
  const first = await status.changeStatus('8', INVALID, 'a');
  const second = await status.changeStatus('8', INVALID, 'b');
  t.check(first.ok && second.ok && entries.get('8').via === 'a',
          'I2. a second revocation succeeds and changes nothing',
          JSON.stringify([first, second, entries.get('8')]));
  log.debug("Leaving register().");
}

// J1. Each format's entry against the credential it is signed into.
async function lifetimes(t, own) {
  log.debug("Entering lifetimes().");
  const config = require('../common/config');
  const issuerModule = require('../oid4vc/vc_issuer');
  const issuer = new issuerModule.VcIssuer(
    issuerModule.VcIssuer.defaultDeps());
  config.setOverride('oid4vci.credentialLifetimeS', 30 * 86400);
  config.setOverride('oid4vci.mdocValidityDays', 365);
  const t0 = Date.now();
  const mdoc = issuer.statusExpiryFor('mso_mdoc');
  const jwt = issuer.statusExpiryFor('dc+sd-jwt');
  const rounded = issuer.unlinkableTimes(Math.floor(Date.now() / 1000))
    .exp * 1000;
  const key = await allocate(own);
  own.attach(key, 'art-j1', Date.now() + 400 * 86400000);
  const entryNow = own.rows().filter(function (r) {
    return String(r.idx) === key;
  })[0];
  t.check(mdoc >= t0 + 365 * 86400000 && jwt >= rounded &&
          entryNow.expiresAt >= Date.now() + 399 * 86400000,
          'J1. an mdoc\'s entry lasts its validity and a JWT\'s its rounded ' +
          'expiry, and attaching the credential raises it to what was signed',
          JSON.stringify([mdoc - t0, jwt - rounded, entryNow.expiresAt]));
  // J3. Entries made before the fix, with the plain thirty days, revoked.
  const day = 86400000;
  const at = 1e12;
  const entries = new Map([
    ['1', entry({ format: 'mso_mdoc', allocatedAt: at, expiresAt: at + 30 * day,
                  status: INVALID, gen: 1 })],
    ['2', entry({ format: 'dc+sd-jwt', allocatedAt: at,
                  expiresAt: at + 30 * day + 1000, status: INVALID, gen: 1 })]]);
  let clock = at + 31 * day;
  const old = new own.VcStatus(Object.assign(own.VcStatus.defaultDeps(), {
    entries: entries, now: function () { return clock; } }));
  const mdocDay31 = old.statusOf('1');
  const freeDay31 = own.VcStatus.liveUntil(entries.get('1')) <= clock;
  clock = at + 30 * day + 2000;
  const jwtLate = old.statusOf('2');
  const jwtLive = own.VcStatus.liveUntil(entries.get('2')) >
    at + 30 * day + 1000;
  clock = at + 366 * day;
  t.check(mdocDay31 === INVALID && !freeDay31 && jwtLate === INVALID &&
          jwtLive && own.VcStatus.liveUntil(entries.get('1')) <= clock,
          'J3. an entry made before the fix lives as long as its format: a ' +
          'revoked mdoc at day 31 keeps its index, a JWT to its rounded hour',
          JSON.stringify([mdocDay31, freeDay31, jwtLate, jwtLive]));
  // J4. A credential with no end of its own: its entry is held for good.
  const forever = (await own.allocate({ base: 'https://sts.test/oid4vci',
    format: 'ldp_vc', configId: 'vc-api', expiresAt: 0 })).key;
  own.attach(forever, 'art-j4', Date.now() + 86400000);
  await own.changeStatus(forever, INVALID, 'a');
  const held = own.rows().filter(function (r) {
    return String(r.idx) === forever;
  })[0];
  const plain = entries.get('1');
  const kept = new Map([['9', entry({ expiresAt: 0, status: INVALID,
                                      gen: 1 })]]);
  clock = at + 3650 * day;
  const later = new own.VcStatus(Object.assign(own.VcStatus.defaultDeps(), {
    entries: kept, now: function () { return clock; } }));
  const merged = own.VcStatus.mergeEntries(entry({ expiresAt: 0 }),
                                           entry({ expiresAt: 5e12 }));
  const replaced = own.VcStatus.mergeEntries(
    entry({ expiresAt: 0, status: INVALID, allocatedAt: 1000 }),
    entry({ expiresAt: 5e12, allocatedAt: 2000 }));
  t.check(!!held && held.expiresAt === 0 &&
          own.VcStatus.liveUntil(held) === Infinity &&
          later.statusOf('9') === INVALID && merged.expiresAt === 0 &&
          own.VcStatus.revokedUntilOf(replaced) > 9e15 && !!plain,
          'J4. an entry for a credential with no end is held for good: ' +
          'revoked, it still reads INVALID ten years on, and neither ' +
          'attaching nor a merge gives it an end',
          JSON.stringify([held, merged.expiresAt, replaced.earlier]));
  // J5. A pre-fix JWT entry whose `exp` was rounded across the hour.
  const hour = 3600000;
  const edge = entry({ format: 'dc+sd-jwt', expiresAt:
                       Math.ceil(at / hour) * hour - 1 });
  t.check(own.VcStatus.liveUntil(edge) >=
          Math.ceil(at / hour) * hour + hour,
          'J5. a pre-fix JWT entry lives an hour past its rounded hour, ' +
          'which covers an `exp` taken a moment after it',
          String(own.VcStatus.liveUntil(edge)));
  log.debug("Leaving lifetimes().");
}

async function allocate(own) {
  log.debug("Entering allocate().");
  const made = await own.allocate({ base: 'https://sts.test/oid4vci',
    format: 'dc+sd-jwt', configId: 'c', expiresAt: Date.now() + 3600000 });
  log.debug("Leaving allocate().");
  return made.key;
}

async function body(t, node) {
  log.debug("Entering body().");
  const own = require('../oid4vc/vc_status');
  const codec = require('../oid4vc/vc_status_codec');
  sectionA(t, own.mergeEntries);
  const there = function (key, status, gen) {
    node.write(HANDLE, key, Object.assign({}, node.stored(HANDLE, key), {
      status: status, changedAt: Date.now(), via: 'node-a' },
      gen === undefined ? {} : { gen: gen }));
  };
  const made = async function () {
    const key = await allocate(own);
    await node.minted.flush();
    return key;
  };
  // The bit the list served here carries.
  const published = async function (key) {
    const token = await new own.VcStatus(own.VcStatus.defaultDeps())
      .tslJwt({ headers: { host: 'sts.test' }, query: {} });
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
      .toString('utf8'));
    return codec.unpackTslValue(codec.decompress(Buffer.from(
      claims.status_list.lst, 'base64url')), 2, Number(key));
  };
  // B.
  const one = await made();
  own.setStatus(one, SUSPENDED, 'here');
  there(one, INVALID, 1);
  await node.minted.flush();
  t.equal(node.stored(HANDLE, one).status + ' ' + own.statusOf(one),
          INVALID + ' ' + INVALID,
          'B1. a suspension saved here over the other node\'s revocation ' +
          'leaves it revoked, in the store and here');
  const two = await made();
  const was = await published(two);
  own.setStatus(two, SUSPENDED, 'here');
  there(two, INVALID, 1);
  await node.arrives(HANDLE, two);
  const now = await published(two);
  await node.minted.flush();
  t.equal([was, now, own.statusOf(two), node.stored(HANDLE, two).status]
    .join(' '), [VALID, INVALID, INVALID, INVALID].join(' '),
          'B2. a revocation that arrives is in the next list served here, ' +
          'behind a suspension made here and not saved yet');
  const three = await made();
  own.setStatus(three, INVALID, 'here');
  await node.minted.flush();
  // An older build's whole copy, which counts nothing.
  there(three, VALID);
  await node.arrives(HANDLE, three);
  const heldNow = own.statusOf(three);
  own.attach(three, 'art');
  await node.minted.flush();
  t.equal(heldNow + ' ' + node.stored(HANDLE, three).status,
          INVALID + ' ' + INVALID,
          'B3. an older build\'s copy does not undo a revocation held here, ' +
          'and the next write of the entry puts it back in the store');
  await doors(t, own.VcStatus);
  await lifetimes(t, own);
  // F.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(await made());
  }
  await Promise.all(many.map(async function (key, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    own.setStatus(key, SUSPENDED, 'here');
    const flushed = i % 2 ? node.minted.flush() : null;
    there(key, INVALID, 1);
    own.setStatus(key, VALID, 'here');
    await flushed;
    await (i % 4 ? node.minted.flush() : node.arrives(HANDLE, key));
  }));
  await node.minted.flush();
  const undone = many.filter(function (key) {
    return node.stored(HANDLE, key).status !== INVALID ||
           own.statusOf(key) !== INVALID;
  });
  t.check(!undone.length, 'F. of twenty at once, no revocation is undone',
          undone.length + ' undone');
  // G.
  const tiers = require('../persistence/tiers');
  t.equal([tiers.claimTierOf('oid4vci.status-index'),
           tiers.claimTierOf('oid4vci.status-change')].join(' '),
          'global global', 'G. an index, and a change of its status, are ' +
          'claimed for every cell, as the list is every cell\'s');
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'vc_status_nodes',
  describe: 'a credential revoked at one node stays revoked whatever ' +
            'another node changes, and one change is made at once (#1590)',
  run: run
};
