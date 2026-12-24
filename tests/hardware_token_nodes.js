// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: hardware_token_nodes.js
//
// ===========================================================================
// TWO NODES WRITING ONE HARDWARE TOKEN LOSE NOTHING (#3146).
//
// The register's writer is synchronous and takes no claim, so two nodes may
// write one token at once. Through the real store code and driver, with the
// other node writing the stored row (`tools/two_node_store.js`):
//
//   A  the merge: the same from either side and in any grouping, and settled
//      after one
//   B  both nodes add a credential to one record: the store and this node
//      keep both, whether this node hears of the other's before its own
//      write or after it
//   C  a credential the other node removed is not written back by this one
//   D  the other node reports the token lost while this one adds a
//      credential: it stays lost, and that credential ends retired, by the
//      entries job or by a second report, whichever is first
//   E  each node makes a record of its own for one device: a report here
//      retires what is on both
//   F  CONCURRENCY: twenty tokens written at both nodes at once
//   G  a device another person registered at the other node a moment ago is
//      refused here (#3168), and one this person holds is not
//   H  whether a device has two records (#3195) is answered once, the store
//      holding the question when the answer is written
//   I  a record reported lost here while the other node merges it into
//      another: the report reaches that one, though it was not to be seen
//      when the report began; and the other order, where the merge is the
//      one that finds the report
//
// What one process does is `hardware_tokens.js`'s.
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'hardware_token_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'hardware_tokens.register';
const ASSERTIONS = 24;
const RUN = Date.now().toString(36);
const WHO = 'htn-carol-' + RUN;

function copy(value) {
  log.debug("Entering copy().");
  log.debug("Leaving copy().");
  return JSON.parse(JSON.stringify(value));
}

// A row's content; whether its entries are owed a write is not content.
function text(row) {
  log.debug("Entering text().");
  const out = Object.assign({}, row);
  delete out.entrySync;
  log.debug("Leaving text().");
  return JSON.stringify(Object.entries(out).sort());
}

function refs(row) {
  log.debug("Entering refs().");
  log.debug("Leaving refs().");
  return ((row && row.credentials) || []).map(function (one) {
    return one.ref;
  }).sort().join(',');
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const at = function (n) {
    return new Date(1760000000000 + n * 1000).toISOString();
  };
  const cred = function (ref, n) {
    return { kind: 'fido', ref: ref, holder: 'u1', addedAt: at(n) };
  };
  const row = function (fields) {
    return Object.assign({ vendor: 'example-keys', serial: 's', holder: 'u1',
      model: '', credentials: [cred('a', 0)], evidence: [], status: 'active',
      lost: null, registeredAt: at(0), updatedAt: at(0), rev: 1 }, fields);
  };
  const lost = { at: at(5), retired: [] };
  const copies = [row({}),
    row({ rev: 2, credentials: [cred('a', 0), cred('b', 1)] }),
    row({ rev: 2, credentials: [cred('a', 0), cred('c', 2)], model: 'K' }),
    row({ rev: 3, credentials: [], removed: [{ kind: 'fido', ref: 'a',
                                               at: at(3) }] }),
    row({ rev: 2, status: 'lost', lost: lost }),
    row({ rev: 3, status: 'lost', lost: Object.assign({}, lost,
      { retired: [{ kind: 'fido', ref: 'a', ok: true }] }) }),
    row({ rev: 3, status: 'lost', lost: Object.assign({}, lost,
      { retired: [{ kind: 'fido', ref: 'a', ok: false },
                  { kind: 'fido', ref: 'b', ok: true }] }) }),
    row({ rev: 4, status: 'active', lost: null, previousLoss: lost,
          credentials: [cred('d', 6)], removed: [{ kind: 'fido', ref: 'a',
                                                   at: at(6) }] }),
    // Registered again, one left over; and a copy that had not heard.
    row({ rev: 4, status: 'active', holder: 'u3', registeredAt: at(7),
          previousLoss: Object.assign({}, lost, { retired: [
            { kind: 'fido', ref: 'a', ok: true },
            { kind: 'fido', ref: 'b', ok: false }] }), credentials: [
            Object.assign(cred('b', 1), { sinceLoss: '' }),
            Object.assign(cred('g', 7), { sinceLoss: lost.at })] }),
    row({ rev: 9, credentials: [Object.assign(cred('a', 0),
      { sinceLoss: '' }), Object.assign(cred('late', 8),
      { sinceLoss: '' })] }),
    // Made at two nodes at once, each its first write.
    row({ registeredAt: at(1), holder: 'u2', credentials: [cred('e', 1)] }),
    // Whether its device has another record, asked and answered.
    row({ twins: { n: 1, state: 'check' } }),
    row({ rev: 2, twins: { n: 2, state: 'yes' } }),
    row({ rev: 2, twins: { n: 2, state: '' } }),
    row({ twins: { n: 3, state: 'check' } }),
    // A row written before the merge.
    row({ rev: undefined, credentials: [cred('f', 0)] })].map(copy);
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(copy(a), copy(b));
      if (text(merge(copy(b), copy(a))) !== text(ab) ||
          text(merge(copy(ab), copy(a))) !== text(ab) ||
          text(merge(copy(b), copy(ab))) !== text(ab)) {
        bad.push(i + '+' + j);
      }
      copies.forEach(function (c, k) {
        if (text(merge(copy(ab), copy(c))) !==
            text(merge(copy(a), merge(copy(b), copy(c))))) {
          bad.push(i + '+' + j + '+' + k);
        }
      });
    });
  });
  t.check(!bad.length, 'A. the merge is the same from either side and in any ' +
          'grouping, and settled after one', bad.slice(0, 12).join(' '));
  log.debug("Leaving sectionA().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const realms = require('../common/realms');
  const ldap = require('../ldap/ldap_server');
  const tokens = require('../common/hardware_tokens');
  const Cls = tokens.HardwareTokens;
  // Product mode's attribute policy asks for these.
  ldap.createUser(WHO, { invent: false, attributes: { cn: 'Carol Test',
    givenName: 'Carol', sn: 'Test', mail: WHO + '@example.com' } });
  sectionA(t, realms.handleFor(HANDLE).mergeRow);

  const seed = function (serial, ref, vendor, through) {
    log.debug("Entering seed().");
    const out = (through || tokens).recordAttested({ username: WHO,
      vendor: vendor || 'Example Keys', serial: serial,
      credential: { kind: 'hotp', ref: ref },
      evidence: { source: 'pskc-import' } });
    log.debug("Leaving seed().");
    return out;
  };
  const here = function (key) {
    log.debug("Entering here().");
    log.debug("Leaving here().");
    return realms.handleFor(HANDLE).read('', key).value;
  };
  // The other node's write: its own copy of the row, changed.
  const there = function (key, change) {
    log.debug("Entering there().");
    const row = node.stored(HANDLE, key);
    change(row);
    row.rev = (Number(row.rev) || 0) + 1;
    node.write(HANDLE, key, row);
    log.debug("Leaving there().");
  };
  const add = function (ref) {
    log.debug("Entering add().");
    log.debug("Leaving add().");
    return function (row) {
      row.credentials.push(Object.assign({}, row.credentials[0],
        { ref: ref, addedAt: new Date().toISOString() }));
    };
  };
  const make = async function (serial) {
    log.debug("Entering make().");
    const made = seed(serial, serial + '-1');
    await node.minted.flush();
    log.debug("Leaving make().");
    return made.token.key;
  };

  // B.
  const one = await make('b1-' + RUN);
  there(one, add('theirs'));
  seed('b1-' + RUN, 'mine');
  await node.minted.flush();
  const wanted = ['b1-' + RUN + '-1', 'mine', 'theirs'].join(',');
  t.equal(refs(node.stored(HANDLE, one)), wanted, 'B. A CREDENTIAL ADDED AT ' +
          'EACH OF TWO NODES: the store keeps both');
  t.equal(refs(here(one)), wanted, 'B. and so does this node');
  t.equal(String(node.stored(HANDLE, one).entrySync), 'pending',
          'B. and the holder\'s entry is written again by the entries job');
  const two = await make('b2-' + RUN);
  there(two, add('theirs'));
  seed('b2-' + RUN, 'mine');
  await node.arrives(HANDLE, two);
  await node.minted.flush();
  t.equal(refs(node.stored(HANDLE, two)) + ' ' + refs(here(two)),
          ['b2-' + RUN + '-1', 'mine', 'theirs'].join(',') + ' ' +
          ['b2-' + RUN + '-1', 'mine', 'theirs'].join(','),
          'B. the other node\'s write arriving before this one is saved ' +
          'takes nothing away');

  // C.
  const three = await make('c-' + RUN);
  there(three, function (row) {
    row.removed = row.credentials.map(function (c) {
      return { kind: c.kind, ref: c.ref,
               at: new Date(Date.now() + 1000).toISOString() };
    });
    row.credentials = [];
  });
  seed('c-' + RUN, 'mine');
  await node.minted.flush();
  t.equal(refs(node.stored(HANDLE, three)), 'mine', 'C. A CREDENTIAL ' +
          'REMOVED AT THE OTHER NODE is not written back by this one');

  // D.
  const four = await make('d-' + RUN);
  there(four, function (row) {
    row.status = 'lost';
    row.lost = { at: new Date().toISOString(), by: 'x', via: 'test',
                 retired: [] };
  });
  seed('d-' + RUN, 'mine');
  await node.minted.flush();
  t.equal(node.stored(HANDLE, four).status + ' ' + here(four).status,
          'lost lost', 'D. A LOSS REPORTED AT THE OTHER NODE stands');
  // The other node's report ends, having retired only what it saw.
  const finish = function (key, ref) {
    log.debug("Entering finish().");
    there(key, function (row) {
      row.lost.retired = [{ kind: 'hotp', ref: ref, ok: true,
                            errorCode: '' }];
    });
    log.debug("Leaving finish().");
  };
  finish(four, 'd-' + RUN + '-1');
  await node.arrives(HANDLE, four);
  const gone = [];
  const register = function (deps) {
    log.debug("Entering register().");
    const made = new Cls(Object.assign(Cls.defaultDeps(), deps));
    made.registerRetirer('hotp', { label: 'HOTP secret',
      retire: function (token, credential) {
        gone.push(credential.ref);
        return { ok: true };
      } });
    log.debug("Leaving register().");
    return made;
  };
  const own = register({});
  const later = register({ now: function () {
    return Date.now() + 600000;
  } });
  await own.syncEntries();
  t.check(!gone.length, 'D. the entries job leaves a report its time to ' +
          'finish', gone.join(','));
  await later.syncEntries();
  await node.minted.flush();
  t.equal(gone.splice(0).join(',') + ' ' + node.stored(HANDLE, four).lost
            .retired.map(function (one) {
              return one.ref + ':' + one.ok;
            }).sort().join(','), 'mine d-' + RUN + '-1:true,mine:true',
          'D. AND THEN RETIRES THE CREDENTIAL THE REPORT NEVER SAW, once');
  const six = await make('d2-' + RUN);
  there(six, function (row) {
    row.status = 'lost';
    row.lost = { at: new Date().toISOString(), by: 'x', via: 'test',
                 retired: [] };
  });
  seed('d2-' + RUN, 'mine');
  await node.minted.flush();
  finish(six, 'd2-' + RUN + '-1');
  await node.arrives(HANDLE, six);
  const second = await own.markLost({ key: six, actor: 'admin',
                                      via: 'test' });
  await node.minted.flush();
  t.check(second.ok && gone.splice(0).join(',') === 'mine' &&
          !Cls.unsettled(node.stored(HANDLE, six)).length,
          'D. A SECOND REPORT RETIRES IT TOO, and only it',
          JSON.stringify(second));
  const third = await own.markLost({ key: six, actor: 'admin', via: 'test' });
  t.check(!third.ok && !gone.length, 'D. and a third has nothing to do',
          JSON.stringify(third));

  // E. A node whose lookup by serial finds nothing yet.
  const blind = new Cls(Cls.defaultDeps());
  blind.sameDevice = function () {
    return null;
  };
  const five = await make('e-' + RUN);
  const split = seed('e-' + RUN, 'other', 'Example Keys Inc.', blind);
  await node.minted.flush();
  t.check(split.ok && split.token.key !== five, 'E. precondition: two ' +
          'records of one device are stored', JSON.stringify(split));
  await own.markLost({ key: five, actor: 'admin', via: 'test' });
  await node.minted.flush();
  t.equal(gone.sort().join(',') + ' ' +
          node.stored(HANDLE, five).status + ' ' +
          node.stored(HANDLE, split.token.key).status,
          'e-' + RUN + '-1,other lost lost',
          'E. ONE REPORT RETIRES WHAT IS ON BOTH RECORDS of the device');

  // F.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(await make('f' + i + '-' + RUN));
  }
  await Promise.all(many.map(async function (key, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    seed('f' + i + '-' + RUN, 'mine');
    const flushed = i % 2 ? node.minted.flush() : null;
    there(key, add('theirs'));
    seed('f' + i + '-' + RUN, 'more');
    await flushed;
    await (i % 4 ? node.minted.flush() : node.arrives(HANDLE, key));
  }));
  await node.minted.flush();
  const short = many.filter(function (key, i) {
    const all = ['f' + i + '-' + RUN + '-1', 'mine', 'more', 'theirs']
      .join(',');
    return refs(node.stored(HANDLE, key)) !== all || refs(here(key)) !== all;
  });
  t.check(!short.length, 'F. of twenty written at both nodes at once, no ' +
          'credential is lost', short.length + ' short: ' +
          short.slice(0, 2).map(function (key) {
            return refs(node.stored(HANDLE, key)) + ' / ' + refs(here(key));
          }).join('; '));

  // G. The lock's catch-up is when this node hears of the other's write.
  const DAVE = 'htn-dave-' + RUN;
  ldap.createUser(DAVE, { invent: false, attributes: { cn: 'Dave Test',
    givenName: 'Dave', sn: 'Test', mail: DAVE + '@example.com' } });
  const seven = await make('g-' + RUN);
  const row = node.stored(HANDLE, seven);
  const hears = function (key, ref) {
    log.debug("Entering hears().");
    const order = [];
    const made = new Cls(Object.assign(Cls.defaultDeps(), {
      refusesSharing: function () {
        return true;
      },
      loadLock: function () {
        return { acquire: async function () {
          order.push('claimed');
          node.write(HANDLE, key, Object.assign(copy(row), {
            serial: key.split('/')[1] }));
          await node.arrives(HANDLE, key);
          return { ok: true };
        }, release: async function () {
          order.push('released');
        } };
      } }));
    log.debug("Leaving hears().");
    return async function (name) {
      const out = await made.underDevice({ username: name,
        vendor: 'Example Keys', serial: key.split('/')[1] }, function () {
        order.push('ran');
        return made.recordAttested({ username: name, vendor: 'Example Keys',
          serial: key.split('/')[1], credential: { kind: 'hotp', ref: ref },
          evidence: { source: 'pskc-import' } });
      });
      return require('../common/error_codes').codeOf(out) + ' ' +
        order.splice(0).join(',');
    };
  };
  // Known here with nothing on it, so the store has the row to write over.
  await make('g2-' + RUN);
  tokens.forgetCredential('hotp', 'g2-' + RUN + '-1');
  await node.minted.flush();
  const late = hears('example-keys/g2-' + RUN, 'daves');
  t.equal(await late(DAVE), 'STS-HWTOKEN-0026 claimed,released',
          'G. A DEVICE REGISTERED AT THE OTHER NODE A MOMENT AGO is refused ' +
          'to another person here, and nothing is written');
  t.equal((await late(WHO)).replace(/^\S* /, ''), 'claimed,ran,released',
          'G. and the person who holds it registers on it');
  await node.minted.flush();
  t.equal(refs(node.stored(HANDLE, 'example-keys/g2-' + RUN)),
          ['daves', 'g-' + RUN + '-1'].join(','),
          'G. the store holds what that person has on it, and no more');

  // H.
  const mark = function (key) {
    log.debug("Entering mark().");
    log.debug("Leaving mark().");
    return JSON.stringify(node.stored(HANDLE, key).twins);
  };
  const pair = await make('h-' + RUN);
  const nameless = seed('h-' + RUN, 'nameless', 'unknown');
  const alone = await make('h2-' + RUN);
  await node.minted.flush();
  const asked = copy(node.stored(HANDLE, pair));
  await tokens.syncEntries();
  await node.minted.flush();
  t.equal([pair, nameless.token.key, alone].map(mark).join(' '),
          '{"n":2,"state":"yes"} {"n":2,"state":"yes"} {"n":2,"state":""}',
          'H. THE STORE HOLDS THE ANSWER, not the question it held before');
  const listed = (await tokens.list({ status: 'duplicate' })).tokens
    .map(function (r) {
      return r.key;
    });
  t.check(listed.indexOf(pair) >= 0 &&
          listed.indexOf(nameless.token.key) >= 0 &&
          listed.indexOf(alone) < 0, 'H. and the two are listed',
          listed.join(' '));
  add('theirs')(asked);
  asked.rev += 1;
  node.write(HANDLE, pair, asked);
  seed('h-' + RUN, 'mine');
  await node.minted.flush();
  t.equal(mark(pair), '{"n":2,"state":"yes"}', 'H. an older copy written by ' +
          'the other node does not ask again');

  // I.
  const kept = await make('i-' + RUN);
  const other = seed('i-' + RUN, 'moved', 'unknown').token.key;
  await node.minted.flush();
  let merged = false;
  const reporting = register({ committed: async function () {
    if (!merged) {
      merged = true;
      there(kept, function (row) {
        row.mergedKeys = [other];
        row.mergedVendors = ['unknown'];
        row.credentials = row.credentials.concat(
          copy(node.stored(HANDLE, other)).credentials);
      });
      await node.arrives(HANDLE, kept);
    }
    await node.minted.flush();
  } });
  gone.splice(0);
  const report = await reporting.markLost({ key: other, reason: 'stolen',
    actor: 'admin', via: 'test' });
  await node.minted.flush();
  t.equal(node.stored(HANDLE, kept).status + ' ' +
          node.stored(HANDLE, other).status, 'lost lost', 'I. A RECORD ' +
          'MERGED AT THE OTHER NODE AS IT IS REPORTED LOST HERE: the one it ' +
          'went into is lost too');
  t.check(report.ok && gone.indexOf('i-' + RUN + '-1') >= 0 &&
          gone.indexOf('moved') >= 0, 'I. and what is on it is retired',
          gone.join(',') + ' ' + JSON.stringify(report));

  // The other order: the report looked before the merge was in the store.
  const stays = await make('i2-' + RUN);
  const goes = seed('i2-' + RUN, 'moved2', 'unknown').token.key;
  await node.minted.flush();
  let lost = false;
  const merging = register({ committed: async function () {
    if (!lost) {
      lost = true;
      there(goes, function (row) {
        row.status = 'lost';
        row.lost = { reason: 'stolen', at: new Date().toISOString(),
                     by: 'admin', via: 'test',
                     retired: [{ kind: 'hotp', ref: 'moved2', ok: true }] };
      });
    }
    await node.minted.flush();
  } });
  gone.splice(0);
  const halfway = await merging.merge({ key: stays, duplicate: goes,
    actor: 'admin', via: 'test' });
  await node.minted.flush();
  t.equal(node.stored(HANDLE, stays).status + ' ' +
          node.stored(HANDLE, goes).status, 'lost lost', 'I. A RECORD ' +
          'REPORTED LOST AT THE OTHER NODE AS IT IS MERGED HERE: the one ' +
          'that stays is lost too');
  t.check(!halfway.ok && gone.indexOf('i2-' + RUN + '-1') >= 0, 'I. and its ' +
          'own credential is retired', gone.join(',') + ' ' +
          JSON.stringify(halfway));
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
  name: 'hardware_token_nodes',
  describe: 'two nodes writing one hardware token lose nothing (#3146)',
  run: run
};
