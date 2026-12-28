// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_register_races.js
//
// ===========================================================================
// ONE AGENT CHANGED IN TWO PLACES AT ONCE (#3028).
//
// An act reads an agent's entry, decides and writes the whole entry back. Two
// request workers or two nodes share only the store, so both can decide on
// the entry as it was. What then stands is `mergeAgent()` in
// `persistence/directory_merge.js`, asked while the row is locked, and again
// where the other process's row is applied.
//
//   A. THE RULE, for every pair of lifecycle and of credential states and in
//      both orders of commit; the histories and their cap; a document nobody
//      can read; and an entry that is not an agent.
//   B. TWO NODE PROCESSES OVER ONE STORE, each the real register over the
//      real directory and the real `persistence.js`. Every race is run with
//      either process committing first and with both at once, and neither is
//      shown the other's change before it has acted. Both processes and the
//      stored row must end alike. An act that legitimately follows is then
//      made in the other process, because a rule that held an agent
//      suspended for good would pass the rest.
//      The last races are of ONE CREDENTIAL REFERENCE and two agents: one
//      process records it, the other is told, and only one agent holds it.
//      Once that one's credential is revoked the other may have it. A
//      process that is killed between its claim and its write holds the
//      reference no longer than the claim's own time, and a claim in one
//      realm holds nothing in another.
//      And two processes that register a version of one agent's schemas at
//      once (#3267) give it two numbers, and both versions are kept.
//   C. ONE PROCESS: an attestation waits for the claim on its digest, and an
//      act that finishes meanwhile is not written over.
//
// WHY IN PROCESS: which process commits first, and that neither has seen the
// other, cannot be arranged over HTTP. `sts_agent_races.js` drives the same
// acts at once over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'agent_register_races',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const CHILD = 'STS_TEST_AGENT_RACES_CHILD';
const FUTURE = '2099-01-01T00:00:00Z';
// The claim on a credential reference while one act binds it.
const BINDING = 'agent-credential';
// The claim on an agent while one act numbers a version of its schemas.
const SCHEMAS = 'agent-schema';

// ---------------------------------------------------------------------------
// A. THE RULE.
// ---------------------------------------------------------------------------
function agentRow(state, changeAt, more) {
  log.debug('Entering agentRow().');
  const change = { at: changeAt, actor: 'who-' + state, from: 'x', to: state };
  log.debug('Leaving agentRow().');
  return { dn: 'cn=a,ou=agents,dc=t', attributes: Object.assign({
    cn: ['a'], entryuuid: ['u'], stsagentlifecycle: [state],
    stsagentlifecyclechange: [JSON.stringify(Object.assign({}, change,
      { history: [change] }))] }, more || {}) };
}

function credential(id, status, at) {
  log.debug('Entering credential().');
  log.debug('Leaving credential().');
  return { id: id, kind: 'spiffe', ref: 'spiffe://t/' + id, status: status,
    rotatedFrom: '', history: [{ at: at, actor: 'a', act: 'issue', from: '',
      to: status }] };
}

function records(credentials, attestations) {
  log.debug('Entering records().');
  log.debug('Leaving records().');
  return { stsagentcredential: [JSON.stringify({ credentials: credentials,
    attestations: attestations || [] })] };
}

function rule(t) {
  log.debug('Entering rule().');
  t.log.info('=== A. the rule ===');
  const merge = require('../persistence/directory_merge');
  const states = ['active', 'restricted', 'suspended', 'quarantined',
                  'expired', 'revoked', 'terminated'];
  const wrong = [];
  states.concat('pending').forEach(function (from) {
    states.forEach(function (mine, i) {
      states.forEach(function (theirs, j) {
        const out = merge.mergeEntry(agentRow(from, '1'),
          agentRow(mine, '2'), agentRow(theirs, '3')).entry.attributes;
        const change = JSON.parse(out.stsagentlifecyclechange[0]);
        const want = states[Math.max(i, j)];
        if (out.stsagentlifecycle[0] !== want || change.to !== want ||
            change.actor !== 'who-' + want || change.history.length !== 2) {
          wrong.push(from + ': ' + mine + ' over ' + theirs + ' gave ' +
            out.stsagentlifecycle[0] + ' ' + JSON.stringify(change));
        }
      });
    });
  });
  t.check(!wrong.length, 'A1. of two lifecycle acts the more severe stands, ' +
    'with its own record and both histories, whichever committed first',
  wrong.slice(0, 3).join(' | '));

  const alone = [['active', agentRow('suspended', '1')],
    ['suspended', agentRow('active', '1')]].map(function (pair) {
    const base = pair[1];
    const noted = JSON.parse(JSON.stringify(base));
    noted.attributes.description = ['noted'];
    return merge.mergeEntry(base, agentRow(pair[0], '2'), noted)
      .entry.attributes.stsagentlifecycle[0];
  });
  t.equal(alone.join(), 'active,suspended',
    'A2. an act no other process answered stands: a resume resumes');

  const order = ['inactive', 'active', 'suspended', 'revoked'];
  const bad = [];
  order.forEach(function (mine, i) {
    order.forEach(function (theirs, j) {
      const side = function (status, at) {
        return agentRow('active', '1', records([Object.assign(
          credential('c', status, at), { mark: at })]));
      };
      const got = JSON.parse(merge.mergeEntry(side('none', '1'),
        side(mine, '2'), side(theirs, '3')).entry.attributes
        .stsagentcredential[0]).credentials;
      if (got.length !== 1 || got[0].status !== order[Math.max(i, j)] ||
          got[0].history.length !== 2) {
        bad.push(mine + ' over ' + theirs + ': ' + JSON.stringify(got));
      }
    });
  });
  t.check(!bad.length, 'A3. and of two changes to one credential the more ' +
    'severe status stands, with both histories', bad.slice(0, 3).join(' | '));

  [['suspended', 'suspended', 'inactive'], ['quarantined',
    'suspended', 'inactive'], ['expired', 'suspended', 'suspended'],
  ['revoked', 'revoked', 'revoked'],
  ['terminated', 'revoked', 'revoked'], ['restricted', 'active',
    'inactive']].forEach(function (row) {
    const started = agentRow('active', '1');
    const issued = agentRow('active', '1', records([
      credential('a', 'active', '2'), credential('b', 'inactive', '2')]));
    [[issued, agentRow(row[0], '3')], [agentRow(row[0], '3'), issued]]
      .forEach(function (pair, i) {
        const got = JSON.parse(merge.mergeEntry(started, pair[0], pair[1])
          .entry.attributes.stsagentcredential[0]).credentials;
        t.equal(got.map(function (one) {
          return one.status;
        }).join(), row[1] + ',' + row[2], 'A4. credentials recorded while ' +
          'the agent became ' + row[0] + ' follow it (' + (i ? 'act' :
          'credential') + ' second)');
      });
  });

  const long = function (at) {
    const row = agentRow('active', at);
    const change = JSON.parse(row.attributes.stsagentlifecyclechange[0]);
    for (let i = 0; i < 20; i += 1) {
      change.history.push({ at: at + i, actor: 'h', from: 'x', to: 'y' });
    }
    row.attributes.stsagentlifecyclechange = [JSON.stringify(change)];
    return row;
  };
  const capped = JSON.parse(merge.mergeEntry(agentRow('pending', '1'),
    long('2'), long('3')).entry.attributes.stsagentlifecyclechange[0]);
  const properties = require('../common/properties');
  t.check(capped.history.length === properties.AGENT_HISTORY_MAX &&
    merge.AGENT_HISTORY_MAX === properties.AGENT_HISTORY_MAX,
  'A5. the merged history keeps the register\'s own cap',
  String(capped.history.length));

  const kept = merge.mergeEntry(agentRow('active', '1'),
    agentRow('active', '1', records([credential('a', 'active', '2')])),
    agentRow('active', '1', { stsagentcredential: ['not json'] }));
  t.equal(kept.entry.attributes.stsagentcredential[0], 'not json',
    'A6. records nobody can read are not replaced by a guess');

  const plain = function (value) {
    return { dn: 'uid=p,dc=t', attributes: { uid: ['p'], entryuuid: ['p'],
      description: ['d'], stsagentcredential: [value] } };
  };
  t.equal(merge.mergeEntry(plain('a'), plain('b'), plain('c')).entry
    .attributes.stsagentcredential[0], 'b',
  'A7. an entry that is not an agent merges as it always did');
  log.debug('Leaving rule().');
}

// ---------------------------------------------------------------------------
// B. THE PARENT: one database, and two processes that dial it over IPC.
// ---------------------------------------------------------------------------
function database() {
  log.debug('Entering database().');
  const db = require('./cluster_lww_stores').fakeDatabase();
  const claims = new Map();
  let tail = Promise.resolve();
  const locks = new Map();
  const state = { db: db, blindAt: null, claims: claims, claim: null,
                  onBinding: null };

  function claimed(text, p) {
    // Only the register's own claims are played. An origin's is answered as
    // held, so each process keeps an origin of its own.
    const ours = ['agent-attestation', BINDING, SCHEMAS].indexOf(p[0]) >= 0;
    if (ours && /^delete from .?sts_cluster_claims/i.test(text)) {
      const held = claims.delete(p.slice(0, 3).join('\n'));
      return { rows: [], rowCount: held ? 1 : 0 };
    }
    if (ours && /^INSERT INTO sts_cluster_claims .*VALUES/.test(text)) {
      // Whoever claims a reference reads the store afterwards, and has to
      // find there what the one before it wrote.
      if (p[0] === BINDING || p[0] === SCHEMAS) {
        state.blindAt = null;
      }
      const key = p.slice(0, 3).join('\n');
      const now = Date.now();
      const had = claims.get(key);
      if (had && had > now) {
        return { rows: [], rowCount: 0 };
      }
      claims.set(key, now + Number(p[5]));
      if (p[0] === BINDING) {
        state.claim = { realm: p[1], key: key, held: Number(p[5]) };
        if (state.onBinding) {
          state.onBinding();
        }
      }
      return { rows: [{ claimed_at: now, expires_at: claims.get(key) }],
               rowCount: 1 };
    }
    return null;
  }

  // A transaction holds the rows it locked until it ends, so the one after
  // it waits; `connection` is whose it is.
  state.query = async function (connection, sql, params) {
    const text = String(sql).replace(/\s+/g, ' ').trim();
    if (text === 'BEGIN') {
      const before = tail;
      tail = new Promise(function (resolve) {
        locks.set(connection, resolve);
      });
      await before;
    }
    const claim = claimed(text, params || []);
    if (claim) {
      return claim;
    }
    const answer = await db.query(sql, params);
    if (/^(COMMIT|ROLLBACK)$/.test(text) && locks.has(connection)) {
      locks.get(connection)();
      locks.delete(connection);
    }
    // While a race is on, neither process is told of the other's change.
    if (state.blindAt !== null &&
        /sts:(latestChangeSeq|changeCeiling|changesSince|changesAt) /
          .test(text)) {
      return { rows: answer.rows.filter(function (row) {
        return row.kind === undefined || row.seq <= state.blindAt;
      }).map(function (row) {
        return row.kind === undefined ? Object.assign({}, row,
          { seq: Math.min(row.seq, state.blindAt) }) : row;
      }), rowCount: answer.rowCount };
    }
    return answer;
  };
  log.debug('Leaving database().');
  return state;
}

function start(state, name) {
  log.debug('Entering start(). ' + name);
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'error',
    STS_LOG_LEVEL: 'error', STS_PERSISTENCE_MODE: 'postgres',
    STS_PERSISTENCE_COORDINATE: 'true',
    // Sessions are not what is raced, and a window needs minted rows. A
    // windowed directory reads from a thread that dials a real database;
    // ou=agents is held whole in either kind.
    LDAP_WORKER_DIRECTORY: 'memory',
    STS_AUTHN_SESSION_WINDOW: 'off' });
  env[CHILD] = name;
  delete env.CONFIG_FILE;
  const child = childProcess.fork(__filename, [], { cwd: ROOT, env: env,
    silent: true });
  const waiting = new Map();
  let said = '';
  let next = 0;
  let gone = false;
  [child.stderr, child.stdout].forEach(function (stream) {
    stream.on('data', function (chunk) {
      said = (said + chunk).slice(-3000);
    });
  });
  child.on('message', function (message) {
    if (message.sql === undefined) {
      const one = waiting.get(message.id);
      waiting.delete(message.id);
      if (message.threw) {
        one.reject(new Error(name + ': ' + message.threw));
      } else {
        one.resolve(message.value);
      }
      return;
    }
    state.query(name + message.connection, message.sql, message.params)
      .then(function (answer) {
        return { query: message.query, answer: answer };
      }, function (e) {
        log.debug('Caught in start(): ' + ((e && e.message) || e));
        return { query: message.query, failed: String((e && e.message) || e) };
      }).then(function (reply) {
        if (!gone) {
          child.send(reply);
        }
      });
  });
  child.on('exit', function (code) {
    gone = true;
    waiting.forEach(function (one) {
      one.reject(new Error(name + ' exited (' + code + '): ' + said));
    });
    waiting.clear();
  });
  log.debug('Leaving start().');
  return {
    ask: function (what, args) {
      next += 1;
      const id = next;
      return new Promise(function (resolve, reject) {
        if (gone) {
          reject(new Error(name + ' is not running: ' + said));
          return;
        }
        waiting.set(id, { resolve: resolve, reject: reject });
        child.send({ id: id, what: what, args: args || [] });
      });
    },
    stop: function () {
      gone = true;
      child.kill('SIGKILL');
    }
  };
}

async function settle(state, nodes) {
  log.debug('Entering settle().');
  state.blindAt = null;
  for (let i = 0; i < 2; i += 1) {
    for (const node of nodes) {
      await node.ask('settle');
    }
  }
  log.debug('Leaving settle().');
}

function statusOf(agent, id) {
  log.debug('Entering statusOf().');
  const found = agent.credentials.filter(function (one) {
    return one.id === id;
  });
  log.debug('Leaving statusOf().');
  return found.length === 1 ? found[0].status : 'found ' + found.length;
}

// Each race: what is done first, the two acts, and what must stand. `c` is
// the id of the credential every agent starts with.
function races(people) {
  log.debug('Entering races().');
  const issue = function (name) {
    return function (w) {
      return ['issueCredential', { kind: 'spiffe',
        ref: 'spiffe://example.test/' + name + '/' + w.stamp }];
    };
  };
  const plain = function (action, body) {
    return function () {
      return [action, body || {}];
    };
  };
  const onCredential = function (action, body) {
    return function (w) {
      return [action, Object.assign({ credential: w.c }, body || {})];
    };
  };
  const attest = function (what) {
    return function (w) {
      return ['attestWorkload', { credential: w.c, expiresAt: FUTURE,
        attestation: what + w.stamp }];
    };
  };
  log.debug('Leaving races().');
  return [
    { name: 'a suspend and an update', a: plain('suspend'),
      b: plain('update', { description: 'said' }),
      then: 'resume',
      ok: function (x) {
        return x.lifecycle === 'suspended' && x.description === 'said';
      } },
    { name: 'a suspend and a restriction',
      a: plain('suspend'), b: plain('restrict'), then: 'resume',
      left: 'restricted',
      ok: function (x, w) {
        return x.lifecycle === 'suspended' &&
          x.lifecycleChange.to === 'suspended' &&
          statusOf(x, w.c) === 'suspended';
      } },
    { name: 'a quarantine and a restriction',
      a: plain('quarantine'), b: plain('restrict'),
      ok: function (x, w) {
        return x.lifecycle === 'quarantined' &&
          statusOf(x, w.c) === 'suspended';
      } },
    { name: 'a quarantine and a resume', first: [plain('suspend')],
      a: plain('quarantine'), b: plain('resume'),
      ok: function (x) {
        return x.lifecycle === 'quarantined';
      } },
    { name: 'a second suspend and a resume', first: [plain('suspend')],
      a: plain('suspend'), b: plain('resume'), then: 'resume',
      ok: function (x) {
        return x.lifecycle === 'suspended';
      } },
    { name: 'a revoke and a resume', first: [plain('suspend')],
      a: plain('revoke'), b: plain('resume'),
      ok: function (x, w) {
        return x.lifecycle === 'revoked' && statusOf(x, w.c) === 'revoked';
      } },
    { name: 'a terminate and an expiry', a: plain('terminate'),
      b: plain('expire'),
      ok: function (x, w) {
        return x.lifecycle === 'terminated' && statusOf(x, w.c) === 'revoked';
      } },
    { name: 'a revoke and an expiry', a: plain('revoke'),
      b: plain('expire'),
      ok: function (x, w) {
        return x.lifecycle === 'revoked' && statusOf(x, w.c) === 'revoked';
      } },
    { name: 'a terminate and an update', a: plain('terminate'),
      b: plain('update', { purpose: 'other' }),
      ok: function (x) {
        return x.lifecycle === 'terminated' && x.purpose === 'other';
      } },
    { name: 'two new credentials', a: issue('one'), b: issue('two'),
      ok: function (x) {
        return x.credentials.length === 3 &&
          x.credentials.every(function (one) {
            return one.status === 'active';
          });
      } },
    { name: 'a suspend and a new credential', a: plain('suspend'),
      b: issue('late'), then: 'resume',
      ok: function (x) {
        // Whoever binds one hears the others first, so a credential of an
        // agent known to be suspended is born inactive.
        return x.lifecycle === 'suspended' && x.credentials.length === 2 &&
          x.credentials.every(function (one) {
            return ['suspended', 'inactive'].indexOf(one.status) >= 0;
          });
      } },
    { name: 'a credential revoked and activated',
      first: [onCredential('suspendCredential')],
      a: onCredential('revokeCredential'),
      b: onCredential('activateCredential'),
      ok: function (x, w) {
        return statusOf(x, w.c) === 'revoked' &&
          x.credentials[0].history.length === 4;
      } },
    { name: 'a credential suspended here and rotated there',
      a: onCredential('suspendCredential'), b: function (w) {
        return ['rotateCredential', { credential: w.c,
          ref: 'spiffe://example.test/next/' + w.stamp }];
      },
      ok: function (x, w) {
        return statusOf(x, w.c) === 'revoked' && x.credentials.length === 2;
      } },
    { name: 'two attestations', a: attest('one'), b: attest('two'),
      ok: function (x) {
        return x.attestations.length === 2 &&
          x.attestations[0].digest !== x.attestations[1].digest;
      } },
    { name: 'a revoke and an attestation', a: plain('revoke'),
      b: attest('late'),
      ok: function (x) {
        return x.lifecycle === 'revoked' && x.attestations.length === 1;
      } },
    { name: 'one attestation offered to both', a: attest('same'),
      b: attest('same'), oneOnly: true,
      ok: function (x) {
        return x.attestations.length === 1;
      } },
    { name: 'two operators', a: plain('update',
      { operators: [people[0]] }), b: plain('update',
      { operators: [people[1]] }),
    ok: function (x) {
      return x.operators.length === 2;
    } },
    { name: 'two capabilities', a: plain('update', { capabilities: ['one'] }),
      b: plain('update', { capabilities: ['two'] }),
      ok: function (x) {
        return x.capabilities.slice().sort().join() === 'one,two';
      } },
    { name: 'a new owner and a new sponsor', a: plain('update',
      { owner: people[0] }), b: plain('update', { sponsor: people[1] }),
    ok: function (x, w, stored) {
      const kinds = JSON.parse(stored.stsagentlifecyclechange[0]).history
        .map(function (one) {
          return one.kind;
        });
      return x.owner !== x.sponsor && kinds.indexOf('reassign') >= 0 &&
        kinds.indexOf('reassign-sponsor') >= 0;
    } }
  ];
}

async function oneRace(t, state, nodes, race, mode) {
  log.debug('Entering oneRace(). ' + race.name);
  const w = { stamp: nodeCrypto.randomBytes(5).toString('hex') };
  const act = async function (node, step) {
    const asked = step(w);
    return node.ask('act', [asked[0], Object.assign({ id: w.id }, asked[1])]);
  };
  const made = await nodes[0].ask('act', ['create', { owner: 'race-owner',
    sponsor: 'race-owner', purpose: 'race' }]);
  w.id = made.agent.id;
  await act(nodes[0], function () {
    return ['activate', {}];
  });
  const first = await act(nodes[0], function () {
    return ['issueCredential', { kind: 'spiffe',
      ref: 'spiffe://example.test/base/' + w.stamp }];
  });
  w.c = first.agent.credentials[0].id;
  for (const step of race.first || []) {
    await act(nodes[0], step);
  }
  await settle(state, nodes);

  state.blindAt = state.db.log.length;
  const sides = mode === 1 ? [[1, race.b], [0, race.a]] :
    [[0, race.a], [1, race.b]];
  const answers = [];
  const one = async function (side) {
    answers.push(await act(nodes[side[0]], side[1]));
    await nodes[side[0]].ask('flush');
  };
  if (mode === 2) {
    await Promise.all(sides.map(one));
  } else {
    await one(sides[0]);
    await one(sides[1]);
  }
  await settle(state, nodes);

  const here = await nodes[0].ask('agent', [w.id]);
  const there = await nodes[1].ask('agent', [w.id]);
  const key = Array.from(state.db.entries.keys()).filter(function (name) {
    return name.indexOf('cn=' + w.id + ',') > 0;
  })[0];
  const stored = state.db.entries.get(key).attrs;
  const accepted = answers.filter(function (x) {
    return x && x.ok === true;
  }).length;
  const order = ['the first act committed first', 'the second committed ' +
    'first', 'both at once'][mode];
  const shown = JSON.stringify({ answers: answers.map(function (x) {
    return x.ok || x.errors;
  }), here: here, there: there }).slice(0, 3000);
  t.check(accepted === (race.oneOnly ? 1 : 2) &&
    race.ok(here, w, stored) && race.ok(there, w, stored) &&
    JSON.stringify(here) === JSON.stringify(there) &&
    stored.stsagentlifecycle[0] === here.lifecycle,
  'B. ' + race.name + ', ' + order, shown);
  if (race.then) {
    const later = await act(nodes[1], function () {
      return [race.then, {}];
    });
    await settle(state, nodes);
    const after = await nodes[0].ask('agent', [w.id]);
    t.check(later.ok === true && after.lifecycle === (race.left || 'active'),
      'B. ' + race.name + ', ' + order + ': a later ' + race.then +
        ' in the other process stands', JSON.stringify([later, after])
        .slice(0, 2000));
  }
  log.debug('Leaving oneRace().');
}

// One reference bound to two agents at once, by an issue in each process or
// by an issue in one and a rotation in the other.
async function oneReference(t, state, nodes, second, mode) {
  log.debug('Entering oneReference(). ' + second + ' ' + mode);
  const errorCodes = require('../common/error_codes');
  const stamp = nodeCrypto.randomBytes(5).toString('hex');
  const ref = 'spiffe://example.test/shared/' + stamp;
  const made = [];
  for (const name of ['one', 'two']) {
    const born = await nodes[0].ask('act', ['create', { owner: 'race-owner',
      sponsor: 'race-owner', purpose: name }]);
    await nodes[0].ask('act', ['activate', { id: born.agent.id }]);
    const own = await nodes[0].ask('act', ['issueCredential',
      { id: born.agent.id, kind: 'spiffe', ref: ref + '/' + name }]);
    made.push({ id: born.agent.id, c: own.agent.credentials[0].id });
  }
  await settle(state, nodes);
  state.blindAt = state.db.log.length;
  const bind = async function (i) {
    const rotates = i === 1 && second === 'rotateCredential';
    const answer = await nodes[i].ask('actCoded', [
      rotates ? 'rotateCredential' : 'issueCredential',
      Object.assign({ id: made[i].id, ref: ref },
        rotates ? { credential: made[i].c } : { kind: 'spiffe' })]);
    await nodes[i].ask('flush');
    return answer;
  };
  const answers = [];
  if (mode === 2) {
    (await Promise.all([0, 1].map(bind))).forEach(function (one, i) {
      answers[i] = one;
    });
  } else {
    answers[mode] = await bind(mode);
    answers[1 - mode] = await bind(1 - mode);
  }
  await settle(state, nodes);
  const holding = async function (node) {
    const out = [];
    for (const one of made) {
      const agent = await node.ask('agent', [one.id]);
      out.push(agent.credentials.filter(function (cred) {
        return cred.ref === ref && cred.status !== 'revoked';
      }).length);
    }
    return out;
  };
  const here = await holding(nodes[0]);
  const there = await holding(nodes[1]);
  const won = answers[0].ok ? 0 : 1;
  const order = ['the first committed first', 'the second committed first',
    'both at once'][mode];
  const name = 'B. one reference and two agents (' + second + '), ' + order;
  t.check(answers.filter(function (one) {
    return one.ok;
  }).length === 1 && here.join() === (won ? '0,1' : '1,0') &&
    there.join() === here.join(),
  name + ': one agent holds it, in both processes',
  JSON.stringify([answers, here, there]).slice(0, 2000));
  const said = answers[1 - won].code;
  t.check((mode === 2 ? ['STS-AGENT-0010', 'STS-AGENT-0850']
    : ['STS-AGENT-0010']).indexOf(said) >= 0 &&
    errorCodes.isKnown(said),
  name + ': the other is told', JSON.stringify(answers));
  if (answers[won].ok && !answers[1 - won].ok) {
    const cred = (await nodes[won].ask('agent', [made[won].id])).credentials
      .filter(function (one) {
        return one.ref === ref;
      })[0];
    await nodes[won].ask('act', ['revokeCredential',
      { id: made[won].id, credential: cred.id }]);
    await nodes[won].ask('flush');
    const again = await nodes[1 - won].ask('actCoded', ['issueCredential',
      { id: made[1 - won].id, kind: 'spiffe', ref: ref }]);
    t.check(again.ok, name + ': and may have it once it is revoked',
      JSON.stringify(again));
  }
  log.debug('Leaving oneReference().');
}

// A process that dies once it has the claim and before it has written.
async function killed(t, state, nodes) {
  log.debug('Entering killed().');
  const ref = 'spiffe://example.test/died/' +
    nodeCrypto.randomBytes(5).toString('hex');
  const born = await nodes[0].ask('act', ['create', { owner: 'race-owner',
    sponsor: 'race-owner', purpose: 'died' }]);
  const id = born.agent.id;
  await nodes[0].ask('act', ['activate', { id: id }]);
  await settle(state, nodes);
  const doomed = start(state, 'node-c');
  await doomed.ask('open');
  const bind = { id: id, kind: 'spiffe', ref: ref };
  state.claim = null;
  state.onBinding = doomed.stop;
  const last = await doomed.ask('actCoded', ['issueCredential', bind])
    .catch(function (e) {
      // Its process is gone, which is what is asked for.
      log.debug('Caught in killed(): ' + ((e && e.message) || e));
      return null;
    });
  state.onBinding = null;
  const claim = state.claim;
  const during = await nodes[1].ask('actCoded', ['issueCredential', bind]);
  t.check(last === null && !!claim && during.ok === false &&
    during.code === 'STS-AGENT-0850', 'B. a process killed with the claim: ' +
    'the reference is being bound', JSON.stringify([last, claim, during]));
  t.check(!!claim && claim.held > 0 && claim.held <= 60000,
    'B. for no longer than a minute', JSON.stringify(claim));
  // That time passes.
  state.claims.set(claim.key, Date.now() - 1);
  const after = await nodes[1].ask('actCoded', ['issueCredential', bind]);
  t.check(after.ok, 'B. and then anybody may have it',
    JSON.stringify(after));
  // Held in another realm, it is free here.
  const cred = (await nodes[1].ask('agent', [id])).credentials[0];
  await nodes[1].ask('act', ['revokeCredential',
    { id: id, credential: cred && cred.id }]);
  const parts = claim.key.split('\n');
  parts[1] = 'elsewhere';
  state.claims.set(parts.join('\n'), Date.now() + 600000);
  const here = await nodes[1].ask('actCoded', ['issueCredential', bind]);
  t.check(!!claim.realm && here.ok, 'B. one reference in two realms is two',
    JSON.stringify([claim, here]));
  log.debug('Leaving killed().');
}

// Two processes add a version for one operation. Each is told its own number.
async function twoVersions(t, state, nodes, mode) {
  log.debug('Entering twoVersions(). ' + mode);
  const born = await nodes[0].ask('act', ['create', { owner: 'race-owner',
    sponsor: 'race-owner', purpose: 'schemas' }]);
  const id = born.agent.id;
  await nodes[0].ask('act', ['activate', { id: id }]);
  await nodes[0].ask('grant', [id]);
  await settle(state, nodes);
  state.blindAt = state.db.log.length;
  const register = async function (i) {
    const answer = await nodes[i].ask('actCoded', ['registerSchema',
      { id: id, operation: 'close_account', schema: JSON.stringify({
        type: 'object', properties: { ['from_' + i]: { type: 'string' } } }) }
    ]);
    await nodes[i].ask('flush');
    return answer;
  };
  const answers = mode === 2 ? await Promise.all([0, 1].map(register))
    : [await register(mode), await register(1 - mode)];
  await settle(state, nodes);
  const seen = [];
  for (const node of nodes) {
    seen.push((await node.ask('versions', [id])).join());
  }
  t.check(answers.every((one) => one.ok) && seen[0] === '1,2,3' &&
    seen[1] === seen[0], 'B. two versions of one schema, ' +
    ['the first committed first', 'the second committed first',
     'both at once'][mode] + ': two numbers, in both processes',
  JSON.stringify([answers, seen]));
  log.debug('Leaving twoVersions().');
}

async function processes(t) {
  log.debug('Entering processes().');
  t.log.info('=== B. two processes over one store ===');
  const state = database();
  const nodes = [start(state, 'node-a')];
  try {
    // One after the other, so the second restores what the first seeded.
    await nodes[0].ask('open');
    for (const name of ['race-owner', 'race-one', 'race-two']) {
      await nodes[0].ask('person', [name]);
    }
    await nodes[0].ask('flush');
    nodes.push(start(state, 'node-b'));
    await nodes[1].ask('open');
    await settle(state, nodes);
    for (const race of races(['race-one', 'race-two'])) {
      for (const mode of [0, 1, 2]) {
        await oneRace(t, state, nodes, race, mode);
      }
    }
    for (const second of ['issueCredential', 'rotateCredential']) {
      for (const mode of [0, 1, 2]) {
        await oneReference(t, state, nodes, second, mode);
      }
    }
    for (const mode of [0, 1, 2]) {
      await twoVersions(t, state, nodes, mode);
    }
    await killed(t, state, nodes);
  } finally {
    nodes.forEach(function (node) {
      node.stop();
    });
  }
  log.debug('Leaving processes().');
}

// ---------------------------------------------------------------------------
// C. ONE PROCESS, AND AN ACT THAT WAITS.
// ---------------------------------------------------------------------------
async function waiting(t) {
  log.debug('Entering waiting().');
  t.log.info('=== C. an act that waits ===');
  const agents = require('../common/agents');
  const ldap = require('../ldap/ldap_server');
  const errorCodes = require('../common/error_codes');
  const stamp = nodeCrypto.randomBytes(5).toString('hex');
  const owner = 'race-c-' + stamp;
  ldap.createUser(owner, { invent: false, attributes: { cn: owner,
    sn: owner, givenName: owner, mail: owner + '@example.test' } });
  const one = async function (name) {
    const id = agents.act('create', { owner: owner, sponsor: owner,
      purpose: name }, 'the-admin').agent.id;
    agents.act('activate', { id: id }, 'the-admin');
    const held = agents.act('issueCredential', { id: id, kind: 'spiffe',
      ref: 'spiffe://example.test/' + name + '/' + stamp }, 'the-admin');
    return { id: id, c: held.agent.credentials[0].id };
  };
  const attest = function (x, name) {
    return agents.act('attestWorkload', { id: x.id, credential: x.c,
      attestation: name + stamp, expiresAt: FUTURE }, 'the-admin');
  };
  const suspended = await one('suspended');
  const wait = attest(suspended, 'one');
  agents.act('suspend', { id: suspended.id }, 'the-admin');
  const answer = await wait;
  const after = agents.list({ agent: suspended.id }).agent;
  t.check(answer.ok === true && after.lifecycle === 'suspended' &&
    after.attestations.length === 1,
  'C1. an attestation that waited does not write a suspend away',
  JSON.stringify(after));
  const revoked = await one('revoked');
  const late = attest(revoked, 'two');
  agents.act('revokeCredential', { id: revoked.id, credential: revoked.c },
    'the-admin');
  const refused = await late;
  const left = agents.list({ agent: revoked.id }).agent;
  t.check(refused.ok !== true &&
    errorCodes.codeOf(refused) === 'STS-AGENT-0015' &&
    left.attestations.length === 0 && statusOf(left, revoked.c) === 'revoked',
  'C2. and is refused for a credential revoked while it waited',
  JSON.stringify(refused));
  const many = await one('many');
  const all = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map(function (i) {
    return attest(many, 'many-' + i + '-');
  }));
  t.check(all.every(function (x) {
    return x.ok === true;
  }) && agents.list({ agent: many.id }).agent.attestations.length === 8,
  'C3. and eight different ones at once are all kept');
  log.debug('Leaving waiting().');
}

// ---------------------------------------------------------------------------
// THE CHILD: the register, the directory and persistence.js over IPC.
// ---------------------------------------------------------------------------
function childMain() {
  log.debug('Entering childMain().');
  const waitingFor = new Map();
  let next = 0;
  const query = function (connection, sql, params) {
    next += 1;
    const id = next;
    return new Promise(function (resolve, reject) {
      waitingFor.set(id, { resolve: resolve, reject: reject });
      process.send({ query: id, connection: connection, sql: String(sql),
        params: params || [] });
    });
  };
  let connections = 0;
  function Client() {
    connections += 1;
    this.id = '/' + connections;
  }
  Client.prototype.query = function (sql, params) {
    return query(this.id, sql, params);
  };
  ['release', 'on', 'removeListener'].forEach(function (name) {
    Client.prototype[name] = function () {};
  });
  Client.prototype.connect = function () {
    return Promise.resolve();
  };
  Client.prototype.end = Client.prototype.connect;
  function Pool() {}
  Pool.prototype.on = function () {};
  Pool.prototype.connect = function () {
    return Promise.resolve(new Client());
  };
  Pool.prototype.query = function (sql, params) {
    return query('pool', sql, params);
  };
  Pool.prototype.end = Client.prototype.connect;
  require('./tools/store_double').install({ Pool: Pool, Client: Client });
  const ldap = require('../ldap/ldap_server');
  const agents = require('../common/agents');
  const persistence = require('../persistence/persistence');
  const does = {
    open: async function () {
      await persistence.start();
      await persistence.coordinate();
      await persistence.flush();
      return persistence.activeMode();
    },
    person: async function (name) {
      const made = ldap.createUser(name, { invent: false, attributes: {
        cn: name, sn: name, givenName: name, mail: name + '@example.test' } });
      return !!(made && made.dn);
    },
    act: async function (action, body) {
      return agents.act(action, body, 'the-admin');
    },
    actCoded: async function (action, body) {
      const answer = await agents.act(action, body, 'the-admin');
      return { ok: answer.ok === true, errors: answer.errors,
        code: require('../common/error_codes').codeOf(answer) || '' };
    },
    agent: async function (id) {
      return agents.list({ agent: id }).agent;
    },
    grant: async function (id) {
      const made = require('../common/agent_delegations').grant({
        delegator: agents.person('race-owner').dn, delegate: 'urn:uuid:' + id,
        sponsor: agents.person('race-owner').dn, scopes: ['openid'],
        audiences: ['https://a.example'], resources: ['https://a.example'],
        operations: ['close_account'], approval: 'ciba', expiresAt: FUTURE });
      const ready = await require('../common/agent_schemas').ensure(id);
      if (made.ok !== true || ready.ok !== true) {
        throw new Error('fixture: ' + JSON.stringify([made, ready]));
      }
      return true;
    },
    versions: async function (id) {
      return require('../common/agent_schemas').view(agents.one(id)).versions
        .filter(function (one) {
          return one.operation === 'close_account' && one.use === 'request';
        }).map(function (one) {
          return one.version;
        }).sort();
    },
    flush: async function () {
      await persistence.flush();
    },
    settle: async function () {
      await persistence.syncNow();
      await persistence.flush();
    }
  };
  process.on('message', function (message) {
    if (message.query) {
      const one = waitingFor.get(message.query);
      waitingFor.delete(message.query);
      if (message.failed) {
        one.reject(new Error(message.failed));
      } else {
        one.resolve(message.answer);
      }
      return;
    }
    Promise.resolve().then(function () {
      return does[message.what].apply(null, message.args);
    }).then(function (value) {
      process.send({ id: message.id, value: value });
    }, function (e) {
      log.debug('Caught in childMain(): ' + ((e && e.message) || e));
      process.send({ id: message.id, threw: (e && e.stack) || String(e) });
    });
  });
  log.debug('Leaving childMain().');
}

async function run(t) {
  log.debug('Entering run().');
  rule(t);
  await waiting(t);
  await processes(t);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[CHILD]) {
  childMain();
}

module.exports = {
  name: 'agent_register_races',
  describe: 'one agent changed by two processes at once (#3028): the more ' +
    'severe act stands, and no credential, attestation, operator or history ' +
    'is lost',
  run: run
};
