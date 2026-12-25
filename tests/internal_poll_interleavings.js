// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: internal_poll_interleavings.js
//
// ===========================================================================
// THE INTERNAL POLL GIVES THE EVENT LOOP BACK, AND WHAT THAT LETS IN (#2614).
//
// The poll took twenty SETs in one turn and asked the token register five
// questions for each, synchronously: a request worker of a cluster run was
// held for up to 28 s. It reads asynchronously now, and gives the loop back
// between SETs and within one, so other work runs while an event is acted
// on. Here that other work is made to happen, at the moment it could matter:
//
//   I1. twenty events about a person who holds 2,000 tokens, 40 of them the
//       console's: the forty are revoked, no other is, the acting asks the
//       store nothing synchronously and reads only the console's, and the
//       loop ran between every two SETs;
//   I2. the SETs of a stream are acted on in order, one at a time, however
//       long the first one's read takes;
//   I3. a token recorded while the read is out, issued in a later second
//       than the event, is kept; the one the event is about is revoked;
//   I4. a person disabled when the read began and enabled before it answered
//       keeps the token; without the enable it is revoked;
//   I5. two runs at once revoke each token once and leave nothing queued;
//   I6. a read that fails leaves the SET queued with everything after it,
//       unrecorded, having revoked what could be read and acknowledged what
//       came before; the next run begins with it;
//   I7. it stays queued for as long as that lasts, hours included, said
//       once in the log when it begins and once when it ends;
//   I8. a row that will not open is not waited for: the rest is revoked, and
//       the event is recorded as failed; two such events are one line in the
//       log, and one more when the surface has acted for a while since; more
//       rows than one read answers leave the SET queued;
//   I9. what was ended could not be written down: nothing is acknowledged
//       (a node that dies there leaves the SETs queued), and the next run,
//       having nothing left to revoke, acknowledges;
//   I10. a run that is no longer its process's takes no further SET;
//   I11. an event that was collected and is still owed (`owed_signals.ts`)
//       stays owed while what it ends cannot be read, and is acted on once
//       it can be. Neither it nor the SET of I7 comes again under another
//       `jti`.
//
// In a CHILD PROCESS: it installs a stand-in reader in `common/realms.js`,
// and listens on a port of its own, plain http, as `global.port`. The people
// (`ipi-…`) and their tokens are made here.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'internal_poll_interleavings',
  level: process.env.LOG_LEVEL || 'info' });

// Runs in the child. Stringified, so it may use nothing from this file's scope.
function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const OUT = process.env.IPI_OUT;
  const ROOT = process.env.IPI_ROOT;
  const http = require('http');
  const finish = function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  };
  (async function () {
    const config = require(ROOT + '/common/config');
    config.setOverride('ssf.enabled', 'true');
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const realms = require(ROOT + '/common/realms');
    const helpers = require(ROOT + '/common/helpers');
    const stats = require(ROOT + '/common/admin_stats');
    const accountState = require(ROOT + '/common/account_state');
    const persistence = require(ROOT + '/persistence/persistence');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const receivers = require(ROOT + '/ssf/ssf_receivers');
    const streams = require(ROOT + '/ssf/ssf_streams');
    const events = require(ROOT + '/ssf/ssf_events');
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(Number(process.env.STS_PORT), '127.0.0.1', resolve);
    });
    receivers.seedStreams();
    const ADMIN = receivers.ADMIN;
    const CONSOLE = 'sts-admin-console';
    const queued = function () {
      return streams.queueOf(receivers.streamFor(ADMIN)).map(function (one) {
        return one.jti;
      });
    };

    // THE STORE: rows filed by the register's own index keys. Every question
    // is noted; `before` runs while an asynchronous one is out.
    const HANDLE = 'admin_stats.tokens';
    const declared = realms.handleFor(HANDLE);
    const stored = new Map();
    const asked = [];
    let before = null;
    let pageRows = 500;
    const under = function (indexKey, also) {
      const out = [];
      stored.forEach(function (value, key) {
        const keys = declared.lookupsOf(value, key) || [];
        if (keys.indexOf(indexKey) >= 0 &&
            (!also || keys.indexOf(also) >= 0)) {
          out.push({ key: key, value: Object.assign({}, value) });
        }
      });
      return out;
    };
    const pending = new Set();
    realms.setPersistObserver(function (handle, realmId, key) {
      if (handle === HANDLE) {
        pending.add(key);
      }
    });
    realms.setOnDemandReader({
      active: function (handle) {
        return handle === HANDLE;
      },
      read: function (handle, realmId, key) {
        return stored.has(key)
          ? { present: true, value: Object.assign({}, stored.get(key)) }
          : { present: false };
      },
      readMany: async function (handle, realmId, keys) {
        const out = new Map();
        keys.forEach(function (key) {
          if (stored.has(key)) {
            out.set(key, Object.assign({}, stored.get(key)));
          }
        });
        return out;
      },
      byIndex: function (handle, realmId, indexKey) {
        asked.push({ sync: true, key: indexKey });
        return under(indexKey);
      },
      indexPageAsync: async function (handle, realmId, indexKey, how) {
        const one = { sync: false, key: indexKey, also: how.also,
                      after: how.after };
        asked.push(one);
        const rows = under(indexKey, one.also).filter(function (row) {
          return row.key > how.after;
        }).sort(function (a, b) {
          return a.key < b.key ? -1 : 1;
        }).slice(0, pageRows);
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
        const page = { rows: rows, unopened: 0,
                       next: rows.length < pageRows ? ''
                         : rows[pageRows - 1].key };
        if (before) {
          await before(one, page);
        }
        one.rows = rows.length;
        return page;
      },
      journalled: function (handle, realmId, key) {
        return handle === HANDLE && pending.has(key);
      }
    });

    let made = 0;
    const person = function (name) {
      ldap.createUser(name, { invent: false });
      return { name: name, sub: String(helpers.subjectForName(name)) };
    };
    const tokenOf = function (who, over) {
      const jti = 'ipi-' + (++made);
      const now = Date.now();
      return Object.assign({ key: jti, jti: jti, kind: 'access_token',
        typ: 'Bearer', revocable: true, username: who.name, sub: who.sub,
        client_id: CONSOLE, iat: Math.floor(now / 1000) - 60,
        exp: Math.floor(now / 1000) + 7200, issuedAt: now - 60000 },
                           over || {});
    };
    const store = function (row) {
      stored.set(row.jti, row);
      return row.jti;
    };
    const send = function (who, uri, payload) {
      const record = receivers.streamFor(ADMIN);
      const claims = events.buildSet({ uri: uri, issuer: record.iss,
        audience: CONSOLE,
        subject: { format: 'iss_sub', iss: record.iss, sub: who.sub },
        payload: payload });
      streams.enqueue(record, { jti: claims.jti,
        token: events.signSetSync(claims), claims: claims,
        queuedAt: new Date().toISOString(), deliveredAt: '',
        counted: false });
      return claims.jti;
    };
    const changed = function (who) {
      return send(who, events.CAEP_PREFIX + 'credential-change',
                  { event_timestamp: Math.floor(Date.now() / 1000),
                    initiating_entity: 'admin', credential_type: 'password',
                    change_type: 'update' });
    };
    const entryOf = function (jti) {
      return receivers.listFor(ADMIN, {}).filter(function (one) {
        return one.jti === jti;
      })[0] || null;
    };
    // The `jti` of every credential-change about a person that reached the
    // surface or waits for it, whoever sent it.
    const changesAbout = function (who) {
      const uri = events.CAEP_PREFIX + 'credential-change';
      const about = function (one) {
        const claims = one.claims || {};
        return !!(claims.events || {})[uri] &&
          (claims.sub_id || {}).sub === who.sub;
      };
      return receivers.listFor(ADMIN, {}).filter(about)
        .concat(streams.queueOf(receivers.streamFor(ADMIN)).filter(about))
        .map(function (one) {
          return one.jti;
        });
    };
    // A revocation sends signals of its own to the same stream: collected
    // here, so that each case starts with nothing waiting.
    const settle = async function () {
      for (let i = 0; i < 20 && queued().length; i++) {
        await receivers.pollAll();
      }
      asked.length = 0;
    };

    // --- I1 ------------------------------------------------------------
    const heavy = person('ipi-heavy');
    const mine = [];
    const theirs = [];
    for (let i = 0; i < 2000; i++) {
      if (i % 50) {
        theirs.push(store(tokenOf(heavy, { client_id: 'ipi-other-app' })));
      } else {
        mine.push(store(tokenOf(heavy)));
      }
    }
    await settle();
    const batch = [];
    for (let i = 0; i < 20; i++) {
      batch.push(changed(heavy));
    }
    // The loop's own count, read as each SET's first question is asked.
    let turns = 0;
    let counting = true;
    (function turn() {
      turns++;
      if (counting) {
        setImmediate(turn);
      }
    })();
    const at = [];
    before = async function (one) {
      if (one.key === 's:' + heavy.sub) {
        at.push(turns);
      }
    };
    await receivers.pollAll();
    before = null;
    const acting = asked.filter(function (one) {
      return !one.sync && one.also === 'c:' + CONSOLE;
    });
    const held = asked.filter(function (one) {
      return one.sync;
    });
    note(mine.every(stats.isRevoked) && !theirs.some(stats.isRevoked),
         'I1. every console token of the person is revoked and no other ' +
         'client\'s is', JSON.stringify([mine.filter(stats.isRevoked).length,
                                         theirs.filter(stats.isRevoked)
                                           .length]));
    note(acting.length >= 40 && acting.every(function (one) {
      return one.rows <= 40;
    }) && held.length < 20,
         'I1. acting on them asked for the console\'s forty and not the ' +
         'person\'s 2,000, and never synchronously once per SET',
         JSON.stringify([acting.length, acting[0], held.length]));
    note(at.length === 20 && at.every(function (n, i) {
      return !i || n > at[i - 1];
    }) && batch.every(function (jti) {
      return queued().indexOf(jti) < 0;
    }),
         'I1. the event loop ran between every two of the twenty SETs, and ' +
         'each is acknowledged', JSON.stringify(at));

    // --- I2 ------------------------------------------------------------
    await settle();
    const three = [person('ipi-a'), person('ipi-b'), person('ipi-c')];
    three.forEach(function (who) {
      store(tokenOf(who));
      changed(who);
    });
    const steps = [];
    before = async function (one) {
      const who = three.filter(function (p) {
        return one.key === 's:' + p.sub;
      })[0];
      if (!who) {
        return;
      }
      steps.push('begin ' + who.name);
      await new Promise(function (resolve) {
        setTimeout(resolve, who === three[0] ? 150 : 1);
      });
      steps.push('end ' + who.name);
    };
    await receivers.pollAll();
    before = null;
    note(steps.join() === three.map(function (who) {
      return 'begin ' + who.name + ',end ' + who.name;
    }).join(), 'I2. the SETs of a stream are acted on one at a time, in the ' +
         'order they were sent, however slow the first is', steps.join());

    // --- I3 ------------------------------------------------------------
    await settle();
    const late = person('ipi-late');
    const early = store(tokenOf(late));
    changed(late);
    let since = null;
    before = async function (one, page) {
      if (one.key === 's:' + late.sub && !since) {
        since = tokenOf(late, { issuedAt: Date.now() + 2000 });
        store(since);
        // Answered as a read that began after it would be.
        page.rows.push({ key: since.jti, value: Object.assign({}, since) });
      }
    };
    await receivers.pollAll();
    before = null;
    note(stats.isRevoked(early) && !!since && !stats.isRevoked(since.jti),
         'I3. a token issued on a later sign-in while the event was acted ' +
         'on is kept, and the one held before it is revoked',
         JSON.stringify([stats.isRevoked(early),
                         since && stats.isRevoked(since.jti)]));

    // --- I4 ------------------------------------------------------------
    await settle();
    const back = person('ipi-back');
    const out = person('ipi-out');
    const backToken = store(tokenOf(back));
    const outToken = store(tokenOf(out));
    [back, out].forEach(function (who) {
      accountState.setDisabled(who.name, true, { by: 'test' });
    });
    await settle();
    // Disabling ends what it ends by itself; these are held after it.
    const kept = store(tokenOf(back));
    const lost = store(tokenOf(out));
    [back, out].forEach(function (who) {
      send(who, events.RISC_PREFIX + 'account-disabled', {});
    });
    let enabled = false;
    before = async function (one) {
      if (one.key === 's:' + back.sub && !enabled) {
        enabled = true;
        accountState.setDisabled(back.name, false, { by: 'test' });
      }
    };
    await receivers.pollAll();
    before = null;
    note(enabled && !stats.isRevoked(kept) && stats.isRevoked(lost),
         'I4. an account enabled again while its account-disabled was acted ' +
         'on keeps its token; one still disabled loses it',
         JSON.stringify([enabled, stats.isRevoked(kept),
                         stats.isRevoked(lost), backToken, outToken]));

    // --- I5 ------------------------------------------------------------
    await settle();
    const twice = person('ipi-twice');
    const both = [];
    for (let i = 0; i < 30; i++) {
      both.push(store(tokenOf(twice)));
    }
    const pair = [changed(twice), changed(twice)];
    const real = stats.revokeUnderAsync;
    let revoked = 0;
    stats.revokeUnderAsync = async function () {
      const n = await real.apply(stats, arguments);
      revoked += n;
      return n;
    };
    await Promise.all([receivers.pollAll(), receivers.pollAll()]);
    stats.revokeUnderAsync = real;
    note(both.every(stats.isRevoked) && revoked === 30 &&
         pair.every(function (jti) {
           return queued().indexOf(jti) < 0 && !!entryOf(jti);
         }),
         'I5. two runs at once revoke each token once, and leave nothing ' +
         'queued', JSON.stringify([revoked, queued().length]));

    // --- I6 ------------------------------------------------------------
    await settle();
    const first = person('ipi-first');
    const unread = person('ipi-unread');
    const after = person('ipi-after');
    const tokens6 = [first, unread, after].map(function (who) {
      return store(tokenOf(who));
    });
    const sets6 = [first, unread, after].map(changed);
    let failing = true;
    // The subject's rows are read; the name's cannot be.
    before = async function (one) {
      if (failing && one.key === 'u:' + unread.sub) {
        throw new Error('the store could not be asked');
      }
    };
    const six = await receivers.pollAll();
    note(stats.isRevoked(tokens6[0]) && queued().indexOf(sets6[0]) < 0 &&
         !!entryOf(sets6[0]),
         'I6. the SET before the one that could not be read is acted on and ' +
         'acknowledged', JSON.stringify(six));
    note(six.failed === 1 && queued().indexOf(sets6[1]) >= 0 &&
         !entryOf(sets6[1]) && stats.isRevoked(tokens6[1]),
         'I6. that one has revoked what could be read, and is neither ' +
         'recorded nor acknowledged',
         JSON.stringify([six.failed, queued().indexOf(sets6[1]),
                         stats.isRevoked(tokens6[1])]));
    note(queued().indexOf(sets6[2]) > queued().indexOf(sets6[1]) &&
         !stats.isRevoked(tokens6[2]),
         'I6. and the one after it waits behind it', '');
    failing = false;
    await receivers.pollAll();
    note(!queued().some(function (jti) {
      return sets6.indexOf(jti) >= 0;
    }) && stats.isRevoked(tokens6[2]) && !!entryOf(sets6[1]) &&
         !entryOf(sets6[1]).reactions.some(function (r) {
           return r.failed;
         }),
         'I6. the next run takes both, and neither is a failure',
         JSON.stringify(entryOf(sets6[1]) && entryOf(sets6[1]).reactions));

    // --- I7 ------------------------------------------------------------
    await settle();
    const token7 = store(tokenOf(unread));
    const waited = changed(unread);
    const said = [];
    const real7 = { error: helpers.log.error, info: helpers.log.info };
    ['error', 'info'].forEach(function (level) {
      helpers.log[level] = function (line) {
        if (/could not collect its events|is collecting its events/
          .test(String(line))) {
          said.push(level + ' ' + String(line).slice(0, 16));
        }
        return real7[level].apply(helpers.log, arguments);
      };
    });
    failing = true;
    const clock = Date.now;
    const seen7 = [];
    // Each run fails with words of its own, as a store going away does.
    let words = 0;
    before = async function (one) {
      if (failing && one.key.slice(2) === unread.sub) {
        throw new Error('the store could not be asked, ' + (++words));
      }
    };
    for (const minutes of [0, 11, 100]) {
      Date.now = function () {
        return clock() + minutes * 60 * 1000;
      };
      await receivers.pollAll();
      seen7.push(queued().indexOf(waited) >= 0 && !entryOf(waited) &&
                 !stats.isRevoked(token7));
    }
    Date.now = clock;
    failing = false;
    await receivers.pollAll();
    before = null;
    helpers.log.error = real7.error;
    helpers.log.info = real7.info;
    note(seen7.join() === 'true,true,true' && words >= 3 &&
         queued().indexOf(waited) < 0 && stats.isRevoked(token7) &&
         entryOf(waited).reactions[0].revoked === 1,
         'I7. one that cannot be read is still queued a hundred minutes on, ' +
         'and is acted on once it can be', JSON.stringify([seen7, words]));
    note(said.length === 2 && /^error \[STS-SSF-0176\]/.test(said[0]) &&
         /^info /.test(said[1]),
         'I7. said once when it begins and once when it ends',
         JSON.stringify(said));

    // --- I8 ------------------------------------------------------------
    await settle();
    const about7 = changesAbout(unread).filter(function (jti) {
      return jti !== sets6[1];
    });
    note(about7.join() === waited,
         'I7. it reached the surface once, under the jti it was sent with',
         JSON.stringify([about7, waited]));
    const sealed = person('ipi-sealed');
    const opens = store(tokenOf(sealed));
    const set8 = changed(sealed);
    const again8 = changed(sealed);
    const said8 = [];
    ['error', 'info'].forEach(function (level) {
      helpers.log[level] = function (line) {
        if (/could not act on|is acting on its events/.test(String(line))) {
          said8.push(level + ' ' + String(line).slice(0, 14));
        }
        return real7[level].apply(helpers.log, arguments);
      };
    });
    let sealedRows = 0;
    before = async function (one, page) {
      if (one.key === 's:' + sealed.sub) {
        sealedRows++;
        page.unopened = sealedRows;
      }
    };
    await receivers.pollAll();
    before = null;
    // An act that works at once ends nothing in the log; one later does.
    for (const minutes of [0, 11]) {
      changed(first);
      Date.now = function () {
        return clock() + minutes * 60 * 1000;
      };
      await receivers.pollAll();
      said8.push('after ' + minutes);
    }
    Date.now = clock;
    helpers.log.error = real7.error;
    helpers.log.info = real7.info;
    note(sealedRows === 2 && (entryOf(again8) || { reactions: [{}] })
      .reactions[0].failed === true && said8.join() ===
        'error [STS-SSF-0111],after 0,info ssf: the Admin,after 11',
         'I8. two events that fail alike are one line, and the end of it ' +
         'is one more', JSON.stringify([sealedRows, said8]));
    const eight = entryOf(set8);
    note(stats.isRevoked(opens) && queued().indexOf(set8) < 0 && !!eight &&
         eight.reactions[0].failed === true && eight.reactions[0]
      .revoked === 1,
         'I8. a row that will not open is not waited for: the rest is ' +
         'revoked and the event recorded as failed',
         JSON.stringify(eight && eight.reactions));

    // More than two pages, and the store gone after the first.
    await settle();
    pageRows = 3;
    const many = [];
    for (let i = 0; i < 8; i++) {
      many.push(store(tokenOf(sealed)));
    }
    const ended = function () {
      return many.filter(function (jti) {
        return stats.isRevoked(jti);
      }).length;
    };
    const setMany = changed(sealed);
    before = async function (one) {
      if (one.after) {
        throw new Error('the store does not answer');
      }
    };
    await receivers.pollAll();
    before = null;
    const part = [ended(), queued().indexOf(setMany) >= 0,
                  !!entryOf(setMany)];
    await receivers.pollAll();
    pageRows = 500;
    note(part[0] > 0 && part[0] < 8 && part[1] && !part[2] &&
         ended() === 8 && queued().indexOf(setMany) < 0,
         'I8. more rows than one read answers, and the next cannot be read: ' +
         'what was read is revoked, the SET stays queued, and the next poll ' +
         'revokes them all', JSON.stringify([part, ended()]));

    // --- I9 ------------------------------------------------------------
    await settle();
    const dies = person('ipi-dies');
    const token9 = store(tokenOf(dies));
    const set9 = changed(dies);
    const answers = persistence.answersAfterCommit;
    const commit = persistence.commitThrough;
    persistence.answersAfterCommit = function () {
      return true;
    };
    persistence.commitThrough = async function () {
      return [{ written: false, error: 'the store went away' }];
    };
    const nine = await receivers.pollAll();
    const waits = queued().indexOf(set9) >= 0;
    persistence.commitThrough = async function () {
      return [{ written: true }];
    };
    await receivers.pollAll();
    persistence.answersAfterCommit = answers;
    persistence.commitThrough = commit;
    note(nine.failed === 1 && nine.acknowledged === 0 && waits &&
         stats.isRevoked(token9) && queued().indexOf(set9) < 0,
         'I9. nothing is acknowledged until what it ended is written down, ' +
         'and the same SET acted on again is then acknowledged',
         JSON.stringify([nine, waits, queued().indexOf(set9)]));

    // --- I10 -----------------------------------------------------------
    await settle();
    const two = [person('ipi-own'), person('ipi-lost')];
    const tokens10 = two.map(function (who) {
      return store(tokenOf(who));
    });
    const sets10 = two.map(changed);
    let owner = true;
    before = async function (one) {
      if (one.key === 's:' + two[0].sub) {
        owner = false;
      }
    };
    await receivers.pollAll({ stillOwner: function () {
      return owner;
    } });
    before = null;
    note(stats.isRevoked(tokens10[0]) && queued().indexOf(sets10[0]) < 0 &&
         !stats.isRevoked(tokens10[1]) && queued().indexOf(sets10[1]) >= 0,
         'I10. a run that stops being its process\'s finishes the SET it ' +
         'is on, acknowledges it, and takes no other',
         JSON.stringify([tokens10.map(stats.isRevoked),
                         sets10.map(function (jti) {
                           return queued().indexOf(jti);
                         })]));

    // --- I11 -----------------------------------------------------------
    await settle();
    const ssf = require(ROOT + '/ssf/ssf');
    const owed = require(ROOT + '/ssf/owed_signals');
    const pep = require(ROOT + '/xacml/xacml_signal_pep');
    const owing = person('ipi-owed');
    const decide = pep.decide;
    pep.decide = function () {
      return { reactions: [], undecided: ['signal-end-sessions'],
               why: 'the policy could not say' };
    };
    const set11 = changed(owing);
    await receivers.pollAll();
    pep.decide = decide;
    const collected = queued().indexOf(set11) < 0 && owed.has(ADMIN, set11);
    // Only the store has it. Creating the person sent a signal, for which
    // their tokens were read, and one this process holds is revoked even
    // while the store is away.
    const token11 = store(tokenOf(owing));
    let asks = 0;
    before = async function (one) {
      // Neither of the lookups by the subject: what one finds is revoked.
      if (one.key.slice(2) === owing.sub) {
        asks++;
        throw new Error('the store could not be asked');
      }
    };
    const stayed = [];
    for (let i = 0; i < 2; i++) {
      await ssf.answerOwedSignals();
      await receivers.pollAll();
      stayed.push(owed.has(ADMIN, set11) && !stats.isRevoked(token11));
    }
    before = null;
    await ssf.answerOwedSignals();
    const done11 = stats.isRevoked(token11) && !owed.has(ADMIN, set11);
    await settle();
    await ssf.answerOwedSignals();
    const reactions11 = (entryOf(set11) || { reactions: [] }).reactions;
    note(collected && asks >= 2 && stayed.join() === 'true,true' && done11 &&
         reactions11.length === 1 && reactions11[0].revoked === 1,
         'I11. an owed event whose tokens cannot be read stays owed at ' +
         'every run, and is acted on once they can be',
         JSON.stringify([collected, asks, stayed, done11, reactions11]));
    note(changesAbout(owing).join() === set11,
         'I11. it reached the surface once, under the jti it was sent with',
         JSON.stringify([changesAbout(owing), set11]));
    counting = false;
    finish();
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    finish();
  });
}

// A port nothing holds, for the child's `global.port`.
function freePort() {
  log.debug("Entering freePort().");
  return new Promise(function (resolve) {
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1', function () {
      const port = probe.address().port;
      probe.close(function () {
        log.debug("Leaving freePort().");
        resolve(port);
      });
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const root = path.join(__dirname, '..');
  const out = path.join(os.tmpdir(), 'sts-ipi-' + process.pid + '-' +
                                     Date.now() + '.json');
  const port = await freePort();
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|SSF_|CAEP_|RISC_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { IPI_OUT: out, IPI_ROOT: root, LOG_LEVEL: 'fatal',
    STS_LOG_LEVEL: 'fatal', STS_PORT: String(port), STS_HTTPS: 'false' });
  const result = await new Promise(function (resolve) {
    childProcess.execFile(process.execPath,
      ['-e', 'const HttpStatus = require(' +
        JSON.stringify(require('path').join(__dirname, '..',
          'common', 'http_status')) +
        ');\n(' + child.toString() + ')()'], {
        cwd: root, env: env, encoding: 'utf8', timeout: 180000,
        maxBuffer: 64 * 1024 * 1024 }, function (error, stdout, stderr) {
        resolve({ status: error ? error.code : 0, stderr: stderr });
      });
  });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.rmSync(out, { force: true });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'internal_poll_interleavings',
  describe: 'the internal poll gives the event loop back between and within ' +
            'SETs, and what runs meanwhile changes nothing an event does ' +
            '(#2614)',
  run: run
};
