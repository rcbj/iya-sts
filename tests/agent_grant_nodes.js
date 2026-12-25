// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_grant_nodes.js
//
// ===========================================================================
// A PLATFORM'S ASSERTION AT TWO PROCESSES OVER ONE STORE (#3028, section 20).
//
// Two real processes, each the whole service with a directory of its own, and
// two tables between them, the claims and the used assertions: files, each
// made with `wx`, which the operating system gives to one of them. `redeem()`
// is the real one, and so are `cluster/cluster_claims.js` and
// `common/used_assertions.js`.
//
//   A  one assertion presented to both is issued one token
//   B  CONTROL: with no shared store it is issued two, so A is the store's
//   C  one new agent named at both at once is made at one of them
//   D  and where the registration has one place left, two new agents get one
//
// WHY IN PROCESS: a second node cannot be made to answer in the same instant
// over HTTP.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const kit = require('./agent_grant_kit.js');

const log = require('bunyan').createLogger({ name: 'agent_grant_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const ROUNDS = 8;

function childMain() {
  const fs = require('fs');
  const path = require('path');
  const ROOT = process.env.AGK_ROOT;
  const DIR = process.env.AGN_DIR;
  const ME = process.env.AGN_ME;
  const ROUNDS = Number(process.env.AGN_ROUNDS);
  const pause = function (ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  };
  const file = function (name) {
    return path.join(DIR, name);
  };
  // Goes on when both processes are at the same place.
  const meet = async function (name) {
    fs.writeFileSync(file(name + '.' + ME), '');
    for (let i = 0; i < 24000; i += 1) {
      if (fs.existsSync(file(name + '.a')) &&
          fs.existsSync(file(name + '.b'))) {
        return;
      }
      await pause(5);
    }
    throw new Error('the other process never reached ' + name);
  };
  const row = function (scope, realm, key) {
    return file('claim.' + Buffer.from([scope, realm, key].join('|'))
      .toString('hex').slice(-180));
  };
  const shared = {
    claimOnce: async function (scope, realm, key, opts) {
      try {
        fs.writeFileSync(row(scope, realm, key), opts.reservation,
          { flag: 'wx' });
      } catch (e) {
        if (e.code !== 'EEXIST') {
          throw e;
        }
        return { claimed: false };
      }
      return { claimed: true, claimedAt: Date.now() };
    },
    releaseClaim: async function (scope, realm, key, reservation) {
      const at = row(scope, realm, key);
      const mine = fs.existsSync(at) &&
        fs.readFileSync(at, 'utf8') === reservation;
      if (mine) {
        fs.unlinkSync(at);
      }
      return mine;
    },
    claimHeld: async function (scope, realm, key) {
      return fs.existsSync(row(scope, realm, key));
    }
  };
  // The history of used assertions, which has a driver of its own.
  const usedStore = {
    claimUsedAssertion: async function (used) {
      const at = file('used.' + Buffer.from(used.realm + '|' + used.key)
        .toString('hex'));
      try {
        fs.writeFileSync(at, JSON.stringify(used), { flag: 'wx' });
      } catch (e) {
        if (e.code !== 'EEXIST') {
          throw e;
        }
        return { claimed: false, live: 1, existing: used };
      }
      return { claimed: true, live: 1 };
    },
    settleUsedAssertion: async function () {
      return true;
    },
    listUsedAssertions: async function () {
      return { rows: [], total: 0 };
    },
    purgeUsedAssertions: async function () {
      return 0;
    },
    removeUsedAssertions: async function () {
      return 0;
    }
  };
  require(ROOT + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const history = w.load('common/used_assertions');
    await history.setStore(usedStore, 'two-process test');
    const robot = w.agent('robot');
    w.delegate(w.alice, robot);
    // One platform: its key and its registration's id are the same in both,
    // as they are for two nodes over one directory.
    if (ME === 'a') {
      const issuer = w.outside.issuer('https://platform.agn.test');
      const small = 'https://one-place.agn.test';
      const wag = function (sub, from) {
        return issuer.sign(Object.assign({ sub: sub, aud: w.ISSUER },
          from ? { iss: from } : {}), { typ: w.outside.WAG });
      };
      const once = [];
      for (let i = 0; i < ROUNDS; i += 1) {
        once.push(wag('robot'));
      }
      fs.writeFileSync(file('platform.json'), JSON.stringify({
        jwks: issuer.jwks, issuer: issuer.issuer, small: small,
        once: once,
        control: wag('robot'),
        newcomer: { a: wag('newcomer'), b: wag('newcomer') },
        last: { a: wag('last-a', small), b: wag('last-b', small) } }));
    }
    await meet('issuer');
    const given = JSON.parse(fs.readFileSync(file('platform.json'), 'utf8'));
    w.must(w.agents.act('issueCredential', { id: robot.id, kind: 'workload',
      issuer: given.issuer, subject: 'robot' }, 'agk'), 'the workload');
    // Shared from here on. The fixture above is each process's own.
    w.load('persistence/persistence').clusterStore = function () {
      return shared;
    };
    const stsCrypto = w.load('common/crypto');
    const random = stsCrypto.randomUuid;
    const register = function (id, name, issuer, limit) {
      stsCrypto.randomUuid = function () {
        return id;
      };
      const site = w.register({ name: name, profile: 'wag', issuer: issuer,
        jwks: JSON.stringify(given.jwks), sponsor: 'alice-' + w.stamp,
        host: robot.host, firstUse: true, operations: ['read'],
        agentLimit: limit });
      stsCrypto.randomUuid = random;
      w.note(site.id === id, 'fixture: both processes have the one ' +
        'registration of ' + name, site.id);
    };
    register('77777777-7777-4777-8777-777777777777', 'Two nodes',
      given.issuer, 2);
    register('88888888-8888-4888-8888-888888888888', 'One place',
      given.small, 1);
    const answers = {};
    const present = async function (name, assertion) {
      await meet(name);
      const got = await w.ask(assertion);
      answers[name] = got.ok ? 'issued' : got.code;
    };
    for (let i = 0; i < ROUNDS; i += 1) {
      await present('once-' + i, given.once[i]);
    }
    await history.setStore({}, 'none');
    await present('control', given.control);
    await history.setStore(usedStore, 'two-process test');
    await present('newcomer', given.newcomer[ME]);
    await present('last', given.last[ME]);
    fs.writeFileSync(file('answers.' + ME), JSON.stringify(answers));
  });
}

function start(dir, me) {
  log.debug('Entering start(). ' + me);
  const out = path.join(dir, 'out.' + me);
  const child = childProcess.spawn(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(kit.environment(out), { AGN_DIR: dir, AGN_ME: me,
        AGN_ROUNDS: String(ROUNDS) }),
      stdio: ['ignore', 'ignore', 'pipe'], timeout: 180000, cwd: kit.ROOT });
  let said = '';
  child.stderr.on('data', function (data) {
    said += data;
  });
  log.debug('Leaving start().');
  return new Promise(function (resolve) {
    child.on('close', function (code) {
      resolve({ me: me, code: code, said: said.slice(-800), out: out });
    });
  });
}

function read(name) {
  log.debug('Entering read().');
  let out = null;
  try {
    out = JSON.parse(fs.readFileSync(name, 'utf8'));
  } catch (e) {
    log.debug('Caught in read(): ' + ((e && e.message) || e));
  }
  log.debug('Leaving read().');
  return out;
}

async function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-agn-'));
  try {
    const ended = await Promise.all([start(dir, 'a'), start(dir, 'b')]);
    ended.forEach(function (one) {
      (read(one.out) || []).forEach(function (found) {
        t.check(found.ok, one.me + ': ' + found.what, found.detail);
      });
    });
    const both = ['a', 'b'].map(function (me) {
      return read(path.join(dir, 'answers.' + me));
    });
    if (!t.check(both[0] && both[1], 'both processes answered',
      JSON.stringify(ended))) {
      return;
    }
    const pair = function (name) {
      return [both[0][name], both[1][name]].sort().join(' ');
    };
    for (let i = 0; i < ROUNDS; i += 1) {
      t.equal(pair('once-' + i), 'STS-AGENT-0618 issued',
        'A. assertion ' + i + ' at both processes is issued one token');
    }
    t.equal(pair('control'), 'issued issued',
      'B. with no shared store it is issued two');
    t.equal(pair('newcomer'), 'STS-AGENT-0629 issued',
      'C. a new agent named at both is made at one');
    t.equal(pair('last'), 'STS-AGENT-0628 issued',
      'D. the last place goes to one of two new agents');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_grant_nodes',
  describe: 'a platform\'s assertion at two processes over one store is ' +
            'redeemed once (#3028)',
  run: run
};
