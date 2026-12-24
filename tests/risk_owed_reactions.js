// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk_owed_reactions.js
//
// ===========================================================================
// WHAT IS OWED TO A CHANGE OF RISK, UNTIL IT IS ANSWERED (#62 P4).
//
//   A. THE ROW'S SHAPE, which the Rust service reads and writes too: a row
//      as each of the two writes it, read back the same, and one that
//      cannot be read left out.
//   B. THE STORE'S CONTRACT, on the memory store always: a level that moved
//      is written with what it owes and says the level it replaced; a level
//      that stays, UNSCORED and a change about nobody owe nothing; a change
//      to a level still owed is part of it; each reaction is claimed by one
//      caller, and so is each later step; the people something is owed to
//      are read a page at a time, over every realm.
//   C. THE SAME CONTRACT ON POSTGRESQL and D. ON MARIADB, through the
//      driver, when STS_TEST_POSTGRES_URL and STS_TEST_MARIADB_URL name
//      servers the test may create a database on (it makes one and drops
//      it) — with TWO drivers, as two nodes have, racing for each step.
//   E. THE ENGINE over stand-ins for what it reaches: a policy that cannot
//      say, a store that cannot claim, what a person held that cannot be
//      read, and conditional access that cannot look each leave the change
//      owed; the next standing and the job answer it; what was claimed is
//      not taken again; a later attempt spares what began after the change;
//      and the job goes on past a realm that has gone.
//
// `tests/risk_response.js` K asks it of the real policy and real sessions,
// and `tests/protocol/sts_risk_owed_reactions.js` of a running service.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const riskOwed = require('../persistence/risk_owed');

const log = require('bunyan').createLogger({ name: 'risk_owed_reactions',
  level: process.env.LOG_LEVEL || 'info' });

const STEP = riskOwed.STEP;

// A row as the Rust service writes it (`sts-store`'s `risk/owed.rs`).
const FROM_RUST = '{"risk-announce":"a1","owed":{"HIGH":{"claim":"a1",' +
  '"at":1000,"username":"ann","previous":"LOW","level":"HIGH","score":21.5,' +
  '"signals":["tor-exit"],"earlierOnly":true,"compromiseAnnounced":false,' +
  '"assessment":"a1","claimed":["risk-announce"],"reacted":false}}}';

function standing(over) {
  log.debug("Entering standing().");
  const s = Object.assign({ realm: 'r', subject: 'ann', score: 1,
                            level: 'LOW', reason: 'x', lastAssessment: 'a0',
                            updatedAt: 1000 }, over || {});
  if (s.owe === undefined) {
    s.owe = { claim: s.lastAssessment, username: s.subject, score: s.score,
              signals: ['tor-exit'], earlierOnly: true,
              compromiseAnnounced: false, assessment: s.lastAssessment };
  }
  log.debug("Leaving standing().");
  return s;
}

function shape(t) {
  log.debug("Entering shape().");
  const actions = JSON.parse(FROM_RUST);
  const read = riskOwed.all(actions);
  t.equal(JSON.stringify(read[0]),
          JSON.stringify(JSON.parse(FROM_RUST).owed.HIGH),
          'A1. a change the Rust service wrote reads back member for member');
  const own = {};
  riskOwed.owe(own, riskOwed.owes('LOW', standing({ level: 'HIGH',
    score: 21.5, lastAssessment: 'a1' })));
  t.check(riskOwed.take(own, 'HIGH', 'a1', STEP.CLAIM, 'risk-announce') &&
          JSON.stringify(own.owed) ===
            JSON.stringify(JSON.parse(FROM_RUST).owed) &&
          own['risk-announce'] === 'a1',
          'A2. and this service writes the same row, the claim kept where ' +
          'claims always were', JSON.stringify(own));
  t.equal(riskOwed.all({ owed: { HIGH: 'x', LOW: null } }).length +
          riskOwed.all(null).length + riskOwed.all({ owed: [] }).length, 0,
          'A3. what is not a change is not read as one');
  log.debug("Leaving shape().");
}

/** The contract, over two stores on one database (or one store twice). */
async function contract(t, at, one, two) {
  log.debug("Entering contract(). " + at);
  const write = function (over, store) {
    return (store || one).upsertSubject(standing(over), true);
  };
  const first = await write();
  t.check(first.before === '' && !first.earlier.length && first.owed &&
          first.owed.previous === '' && first.owed.level === 'LOW',
          at + '1. a first standing replaces nothing and owes its level',
          JSON.stringify(first));
  const stays = await write({ score: 2, lastAssessment: 'a0b',
                              updatedAt: 1001 }, two);
  t.check(stays.before === 'LOW' && stays.owed === null &&
          stays.earlier.length === 1 && stays.earlier[0].claim === 'a0',
          at + '2. a level that stays owes nothing, and hands over what is ' +
          'still owed from before', JSON.stringify(stays));
  const rose = await write({ level: 'HIGH', score: 21.5,
                             lastAssessment: 'a1', updatedAt: 2000 });
  t.check(rose.before === 'LOW' && rose.owed.previous === 'LOW' &&
          rose.owed.at === 2000 && rose.owed.score === 21.5 &&
          rose.owed.claim === 'a1' && rose.earlier.length === 1,
          at + '3. a level that moved owes the change from the level the ' +
          'row had', JSON.stringify(rose));
  const row = await two.subjectOf('r', 'ann', true);
  t.check(row.level === 'HIGH' && row.previousLevel === 'LOW' &&
          row.crossedAt === 2000 && row.updatedAt === 2000,
          at + '4. and the standing says when it crossed',
          JSON.stringify(row));
  const nobody = await write({ subject: 'nob', level: 'HIGH',
                               owe: { claim: 'n', username: '' } });
  const plain = await write({ subject: 'nob', level: 'LOW', owe: null });
  const unscored = await write({ subject: 'nob', level: 'UNSCORED' });
  t.check(!nobody.owed && !plain.owed && !unscored.owed,
          at + '5. a change about nobody named, one that asks for nothing ' +
          'and a level that is none owe nothing');
  const from = await write({ subject: 'nob', level: 'LOW' });
  t.check(from.before === 'UNSCORED' && from.owed.previous === '',
          at + '6. UNSCORED is no level to have come from',
          JSON.stringify(from));

  const who = { realm: 'r', subject: 'ann', level: 'HIGH', claim: 'a1' };
  const race = function (step, reaction) {
    const all = [];
    for (let i = 0; i < 12; i++) {
      all.push((i % 2 ? one : two).owedStep(who, step, reaction, true));
    }
    return Promise.all(all).then(function (won) {
      return won.filter(Boolean).length;
    });
  };
  const wins = [await race(STEP.CLAIM, 'risk-announce'),
                await race(STEP.CLAIM, 'risk-end-sessions'),
                await one.owedStep(Object.assign({}, who, { claim: 'other' }),
                                   STEP.CLAIM, 'risk-disable', true) ? 1 : 0];
  t.equal(wins.join(), '1,1,0', at + '7. twelve callers at once: each ' +
          'reaction is claimed by one, and by none for another change');

  await write({ level: 'LOW', lastAssessment: 'a2', updatedAt: 3000 });
  const again = await write({ level: 'HIGH', lastAssessment: 'a3',
    updatedAt: 4000, owe: { claim: 'a3', username: 'ann', score: 30,
      signals: ['account-failures'], earlierOnly: false,
      compromiseAnnounced: true, assessment: 'a3' } });
  t.check(again.owed.signals.join() === 'account-failures,tor-exit' &&
          again.owed.compromiseAnnounced === false &&
          again.owed.claimed.length === 0 && again.owed.at === 4000,
          at + '8. a change to a level still owed takes the earlier one in: ' +
          'its signals, and that nobody had told of them',
          JSON.stringify(again.owed));
  who.claim = 'a3';
  const rest = [await race(STEP.REACTED, ''), await race(STEP.SETTLE, '')];
  t.equal(rest.join(), '1,1', at + '9. the last two steps are made by one ' +
          'caller each');
  const after = await write({ level: 'HIGH', lastAssessment: 'a4',
                              updatedAt: 5000 });
  t.equal(after.earlier.map(function (each) {
    return each.level;
  }).join(), 'LOW', at + '10. a settled change is owed no more, and the ' +
          'others still are');

  const moves = [];
  for (let i = 0; i < 10; i++) {
    moves.push(write({ level: 'MEDIUM', lastAssessment: 'm' + i,
                       updatedAt: 6000 + i }, i % 2 ? one : two));
  }
  const moved = (await Promise.all(moves)).filter(function (each) {
    return each.owed;
  });
  t.check(moved.length === 1 && moved[0].before === 'HIGH',
          at + '11. ten standings at once: one of them made the change',
          JSON.stringify(moved));
  const firsts = await Promise.all(moves.map(function (_each, i) {
    return write({ subject: 'eve', level: 'HIGH', lastAssessment: 'f' + i },
                 i % 2 ? one : two);
  }));
  t.equal(firsts.filter(function (each) {
    return each.owed;
  }).length, 1, at + '12. and ten FIRST standings at once owe one change');

  await write({ realm: 'b', subject: 'zoe' });
  const seen = [];
  let last = null;
  for (;;) {
    const page = await one.owedAfter(last, 1, true);
    if (!page.length) {
      break;
    }
    last = page[0];
    seen.push(last.realm + '/' + last.subject + ':' + last.changes.length);
  }
  t.equal(seen.join(' '), 'b/zoe:1 r/ann:2 r/eve:1 r/nob:1',
          at + '13. the people something is owed to, a page at a time over ' +
          'every realm');
  log.debug("Leaving contract().");
}

// The two tables as each engine's schema has them.
function tablesFor(engine) {
  log.debug("Entering tablesFor(). " + engine);
  const wanted = ['sts_changes', 'sts_risk_subjects'];
  if (engine === 'mariadb') {
    log.debug("Leaving tablesFor().");
    return require('../persistence/schema_mariadb').SCHEMA_OBJECTS
      .filter(function (object) {
        return wanted.indexOf(object.name) >= 0;
      }).map(function (object) {
        return object.statement;
      });
  }
  const sql = fs.readFileSync(path.join(__dirname, '..', 'postgres',
                                        'schema.sql'), 'utf8');
  log.debug("Leaving tablesFor().");
  return wanted.map(function (name) {
    return new RegExp('CREATE TABLE IF NOT EXISTS ' + name +
                      ' \\([\\s\\S]*?\\n\\);').exec(sql)[0];
  });
}

async function onDatabase(t, at, engine) {
  log.debug("Entering onDatabase(). " + engine);
  const name = engine === 'mariadb' ? 'STS_TEST_MARIADB' : 'STS_TEST_POSTGRES';
  const url = process.env[name + '_URL'] || '';
  if (!url) {
    t.log.info('=== ' + at + '. skipped: ' + name + '_URL names no database ' +
               '===');
    log.debug("Leaving onDatabase(). Skipped.");
    return;
  }
  t.log.info('=== ' + at + '. the contract on ' + engine + ' ===');
  const knexStore = require('../persistence/knex_store');
  const driverModule = require('../persistence/persistence_postgres');
  const RiskStore = require('../risk/risk_store').RiskStore;
  const scratch = 'risk_owed_' + process.pid;
  const scoped = url.replace(/\/[^/?]*(\?|$)/, '/' + scratch + '$1');
  const admin = knexStore.openConnection({ connectionString: url });
  await admin.connect();
  await admin.query('CREATE DATABASE ' + scratch);
  const setUp = knexStore.openConnection({ connectionString: scoped });
  const drivers = [];
  try {
    await setUp.connect();
    for (const ddl of tablesFor(engine)) {
      await setUp.query(ddl);
    }
    const ca = process.env[name + '_CA'];
    const node = function () {
      const driver = driverModule.create({
        url: scoped + (scoped.indexOf('?') >= 0 ? '&' : '?') +
          'sslmode=require',
        log: log, verifyTls: true, tlsCa: ca ? fs.readFileSync(ca, 'utf8') : '',
        poolMax: 6, engine: engine });
      drivers.push(driver);
      const store = new RiskStore(RiskStore.defaultDeps());
      store.setDriver(driver, engine);
      return store;
    };
    const one = node();
    t.check(one.inDatabase(), at + '0. the driver carries every method of ' +
            'the risk group');
    await contract(t, at, one, node());
    const column = 'SELECT actions FROM sts_risk_subjects WHERE subject = ' +
      '\'zoe\'';
    const read = async function () {
      const held = (await setUp.query(column)).rows[0].actions;
      return typeof held === 'string' ? JSON.parse(held) : held;
    };
    const written = await read();
    t.equal(Object.keys(written.owed.LOW).sort().join(),
            Object.keys(JSON.parse(FROM_RUST).owed.HIGH).sort().join(),
            at + '14. the row as written has the shared shape\'s members');
    await setUp.query('UPDATE sts_risk_subjects SET actions = \'' +
                      FROM_RUST + '\' WHERE subject = \'zoe\'');
    const taken = [];
    for (const reaction of ['risk-announce', 'risk-end-sessions']) {
      taken.push(await one.owedStep({ realm: 'b', subject: 'zoe',
        level: 'HIGH', claim: 'a1' }, STEP.CLAIM, reaction, true));
    }
    t.check(taken.join() === 'false,true' &&
            (await read()).owed.HIGH.claimed.join() ===
              'risk-announce,risk-end-sessions',
            at + '15. and a row the Rust service wrote is gone on with: ' +
            'what it claimed is claimed', JSON.stringify(taken));
  } finally {
    for (const driver of drivers) {
      await driver.close();
    }
    await setUp.end();
    await admin.query('DROP DATABASE ' + scratch);
    await admin.end();
  }
  log.debug("Leaving onDatabase().");
}

// An engine over a memory store and stand-ins; `world` says how each
// behaves and records what was asked of it.
function engineOver(world) {
  log.debug("Entering engineOver().");
  const RiskEngine = require('../risk/risk_engine').RiskEngine;
  const RiskStore = require('../risk/risk_store').RiskStore;
  const store = new RiskStore(RiskStore.defaultDeps());
  const quiet = function () {};
  const modules = {
    '../xacml/xacml_risk_pep': { decide: function (change) {
      world.asked.push(change);
      if (world.policy === 'throws') {
        throw new Error('no policy store');
      }
      return world.policy === 'silent'
        ? { reactions: ['risk-announce'], policy: 'p', undecided: 'no answer' }
        : { reactions: ['risk-announce', 'risk-end-sessions'], policy: 'p',
            undecided: '' };
    } },
    '../common/account_state': {
      heldBy: function (_who, before) {
        if (world.held === 'throws') {
          throw new Error('no session store');
        }
        return before === undefined ? ['s1', 's2'] : ['before ' + before];
      },
      endEverything: function (_who, opts) {
        world.ended.push(opts.selection);
        return { ended: true };
      } },
    '../ssf/ssf': { riskAutoEmit: function (one) {
      world.announced.push(one.current);
      return Promise.resolve();
    } },
    '../conditional-access/ca_service': { reevaluate: function () {
      world.looked++;
      return { endedSessions: false, undecided: world.access === 'silent' };
    } },
    '../common/audit': { audit: function (row) {
      world.audited.push(row.summary);
    } },
    '../common/realms': {
      get: function (id) {
        return id === 'gone' ? null : { id: id };
      },
      run: function (_realm, fn) {
        return fn();
      } }
  };
  const deps = Object.assign(RiskEngine.defaultDeps(), {
    log: { debug: quiet, info: quiet, warn: function (line) {
      world.warned.push(line);
    } },
    store: store,
    mode: function () {
      return { observesRiskOnly: function () {
        return false;
      }, isProduct: function () {
        return true;
      } };
    },
    lazy: function (name) {
      return modules[name];
    }
  });
  const engine = new RiskEngine(deps);
  engine.enforced = function () {
    return true;
  };
  log.debug("Leaving engineOver().");
  return { engine: engine, store: store };
}

async function engineCases(t) {
  log.debug("Entering engineCases().");
  const settle = function () {
    return new Promise(function (resolve) {
      setTimeout(resolve, 20);
    });
  };
  const fresh = function (over) {
    return Object.assign({ policy: '', held: '', access: '', asked: [],
                           ended: [], announced: [], audited: [], warned: [],
                           looked: 0 }, over || {});
  };
  let turn = 0;
  // A person's standing going to `level`, as a sign-in's assessment.
  const goes = async function (engine, level, over) {
    turn += 1;
    const o = Object.assign({ realm: 'r', phase: 'user' }, over || {});
    await engine.moveStanding({ realm: o.realm, subject: 'ann', score: 9,
      level: level, reason: 'tor-exit', lastAssessment: 'e' + turn,
      updatedAt: 1000 * turn }, 'ann', { level: level, score: 9,
      signals: ['tor-exit'], assessmentId: 'e' + turn, at: Date.now() },
      { id: 'e' + turn, level: level, score: 9, phase: o.phase,
        signals: [{ signal: 'tor-exit' }] });
    await settle();
  };
  const owedNow = async function (store) {
    const people = await store.owedAfter(null, 10, false);
    return people.map(function (who) {
      return who.changes.map(function (one) {
        return one.level + (one.reacted ? ' reacted' : '') + ' [' +
               one.claimed.join() + ']';
      }).join();
    }).join(' ');
  };

  let world = fresh();
  let on = engineOver(world);
  await goes(on.engine, 'HIGH');
  t.check(await owedNow(on.store) === '' && world.audited.length === 1 &&
          JSON.stringify(world.ended) === '[["s1","s2"]]' &&
          world.looked === 1,
          'E1. a change that is answered is owed no more: the sessions held ' +
          'before the sign-in, by name', JSON.stringify(world));

  for (const policy of ['throws', 'silent']) {
    world = fresh({ policy: policy });
    on = engineOver(world);
    await goes(on.engine, 'HIGH');
    const waiting = await owedNow(on.store);
    const early = world.ended.length;
    const at = 1000 * turn;
    world.policy = '';
    const ran = await on.engine.answerAllOwed({});
    t.check(waiting === (policy === 'silent' ? 'HIGH [risk-announce]'
                                             : 'HIGH []') && !early &&
            JSON.stringify(world.ended) === '[["before ' + at + '"]]' &&
            world.announced.join() === 'HIGH' && ran.answered === 1 &&
            await owedNow(on.store) === '',
            'E2 (' + policy + '). a policy that cannot say leaves the ' +
            'change owed; the job takes what is left, once, and spares what ' +
            'began after the change', waiting + ' ' + JSON.stringify(world));
    const more = await on.engine.answerAllOwed({});
    t.check(more.answered === 0 && more.owed === 0 && world.ended.length === 1,
            'E3 (' + policy + '). and has nothing to do the next time');
  }

  world = fresh({ policy: 'throws' });
  on = engineOver(world);
  await goes(on.engine, 'HIGH');
  world.policy = '';
  await goes(on.engine, 'HIGH');
  t.check(world.ended.length === 1 && await owedNow(on.store) === '',
          'E4. the next standing answers it, though it moved no level',
          JSON.stringify(world));

  world = fresh();
  on = engineOver(world);
  const claims = on.store.owedStep;
  on.store.owedStep = function () {
    return Promise.reject(new Error('no database'));
  };
  await goes(on.engine, 'HIGH');
  const unclaimed = world.ended.length + world.announced.length;
  on.store.owedStep = claims;
  await on.engine.answerAllOwed({});
  t.check(unclaimed === 0 && world.ended.length === 1 &&
          await owedNow(on.store) === '',
          'E5. a reaction that cannot be claimed is not taken, and stays ' +
          'owed', JSON.stringify(world));

  world = fresh({ held: 'throws' });
  on = engineOver(world);
  await goes(on.engine, 'HIGH');
  const unread = await owedNow(on.store);
  world.held = '';
  await on.engine.answerAllOwed({});
  t.check(unread === 'HIGH [risk-announce]' && world.ended.length === 1 &&
          world.announced.length === 1,
          'E6. nor is ending what cannot be listed claimed', unread);

  world = fresh({ access: 'silent' });
  on = engineOver(world);
  await goes(on.engine, 'HIGH');
  const unlooked = await owedNow(on.store);
  world.access = '';
  const looked = await on.engine.answerAllOwed({});
  t.check(unlooked === 'HIGH reacted [risk-announce,risk-end-sessions]' &&
          looked.answered === 1 && world.looked === 2 &&
          world.asked.length === 1 && world.audited.length === 1,
          'E7. conditional access that could not look is asked again, and ' +
          'the policy is not', unlooked + ' ' + JSON.stringify(world));

  world = fresh({ policy: 'throws' });
  on = engineOver(world);
  await goes(on.engine, 'HIGH', { phase: 'session' });
  await goes(on.engine, 'HIGH', { realm: 'gone' });
  world.policy = '';
  const past = await on.engine.answerAllOwed({});
  t.check(past.answered === 1 && past.owed === 0 &&
          JSON.stringify(world.ended) === '[null]',
          'E8. the job goes past a realm that has gone, and a change found ' +
          'on a live session ends everything', JSON.stringify([past, world]));

  world = fresh({ policy: 'throws' });
  on = engineOver(world);
  await goes(on.engine, 'HIGH');
  const both = await Promise.all([1, 2, 3].map(function () {
    world.policy = '';
    return on.engine.answerAllOwed({});
  }));
  t.check(world.ended.length === 1 && world.announced.length === 1 &&
          world.audited.filter(function (line) {
            return /risk-end-sessions/.test(line);
          }).length === 1,
          'E9. three attempts at once take each reaction once',
          JSON.stringify([both, world]));
  world = fresh({ policy: 'throws' });
  on = engineOver(world);
  const clock = Date.now;
  Date.now = function () {
    return 1000 * turn + 9999;
  };
  await goes(on.engine, 'HIGH');
  world.policy = '';
  await on.engine.answerAllOwed({});
  await on.engine.moveStanding({ realm: 'r', subject: 'ann', score: 9,
    level: 'HIGH', lastAssessment: 'same', updatedAt: 1 }, 'ann', null,
    { id: 'same', level: 'HIGH', signals: [] });
  await settle();
  const left = world.ended.length;
  Date.now = clock;
  await on.engine.answerAllOwed({});
  t.check(left === 0 && world.ended.length === 1,
          'E11. for ten seconds a change is left to its first attempt, by ' +
          'the job and by a standing', left + ' ' + JSON.stringify(world));
  const stopped = await engineOver(world).engine.answerAllOwed({
    stillOwner: function () {
      return false;
    } });
  t.equal(stopped.answered, 0, 'E10. a run that is no longer the job\'s ' +
          'stops');
  log.debug("Leaving engineCases().");
}

async function run(t) {
  log.debug("Entering run().");
  shape(t);
  const RiskStore = require('../risk/risk_store').RiskStore;
  const memory = new RiskStore(RiskStore.defaultDeps());
  await contract(t, 'B', memory, memory);
  await onDatabase(t, 'C', 'postgres');
  await onDatabase(t, 'D', 'mariadb');
  await engineCases(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'risk_owed_reactions',
  describe: 'the reactions a change of a person\'s risk level is owed (#62 ' +
            'P4): written with the level, claimed once by one node, ' +
            'answered at the next standing or by the risk.owed-reactions ' +
            'job, in memory, on PostgreSQL and on MariaDB',
  run: run
};
