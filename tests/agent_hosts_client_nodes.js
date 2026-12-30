// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts_client_nodes.js
//
// ===========================================================================
// ONE CLIENT, TWO PROCESSES, ONE STORE OF CLAIMS (#3028, section 17).
//
// Two node processes, each with a host register of its own that never hears
// of the other's, which is what two nodes are at the moment both name one
// client. All they share is the claims, kept here as files created
// exclusively. Each step tells both at once:
//
//   A  both create a host for one client: one is made, one refused 0580
//   B  both move a host to one client: the same
//   C  the claim is given back when a host lets go of the client, is
//      deleted, or was refused for something else
//   D  a claim store that cannot be asked refuses, under a code of its own
//   E  a claim follows the client id when two copies of a host are merged
//   F  a realm removed and made again under the same id starts with no claim
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'agent_hosts_client_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const DIR = 'AGENT_HOSTS_CLIENT_DIR';
const ANSWER_MS = 60000;
const ROUNDS = 10;
const TAKEN = 'STS-AGENT-0926';
const UNSURE = 'STS-AGENT-0584';
const ADMIN = { dn: 'uid=root,ou=users,dc=example', name: 'root',
                standing: ['administrator'], kind: 'person', keys: [] };
const ALICE = 'uid=alice,ou=users,dc=example';

// The claims table as files: creating one exclusively is the store's one
// atomic statement.
function fileClaims(dir) {
  log.debug("Entering fileClaims().");
  const at = function (scope, realm, key) {
    return path.join(dir, encodeURIComponent([scope, realm, key].join('|')));
  };
  const release = function (scope, realm, key, reservation) {
    const file = at(scope, realm, key);
    if (!fs.existsSync(file) ||
        fs.readFileSync(file, 'utf8') !== reservation) {
      return Promise.resolve(false);
    }
    fs.unlinkSync(file);
    return Promise.resolve(true);
  };
  log.debug("Leaving fileClaims().");
  return {
    claimOnce: function (scope, realm, key, once) {
      if (fs.existsSync(path.join(dir, 'down'))) {
        return Promise.reject(new Error('the store is away'));
      }
      try {
        fs.writeFileSync(at(scope, realm, key), once.reservation,
                         { flag: 'wx', mode: 0o600 });
      } catch (e) {
        log.debug("Caught in claimOnce(): " + ((e && e.message) || e));
        return Promise.resolve({ claimed: false });
      }
      return Promise.resolve({ claimed: true, claimedAt: Date.now() });
    },
    releaseClaim: release,
    purgeClaims: function () {
      return Promise.resolve(0);
    }
  };
}

// One node: it does what the parent says, and answers.
function node() {
  log.debug("Entering node().");
  const claims = fileClaims(process.env[DIR]);
  require('../persistence/persistence').clusterStore = function () {
    return claims;
  };
  const hosts = require('../common/agent_hosts');
  // Each client id is its own application's (#3521): what is raced here is
  // the claim.
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  const codeOf = require('../common/error_codes').codeOf;
  process.on('message', async function (say) {
    let answer;
    if (say.act === 'indexed') {
      process.send({ hosts: hosts.deps.hosts.keys('client:' + say.args[0])
        .length });
      return;
    }
    try {
      const out = await hosts[say.act].apply(hosts, [ADMIN].concat(say.args));
      answer = { ok: out.ok === true, code: codeOf(out) || '',
                 id: out.id || (out.host || {}).id };
    } catch (e) {
      log.debug("Caught in node(): " + ((e && e.message) || e));
      answer = { ok: false, code: 'threw ' + ((e && e.stack) || e) };
    }
    process.send(answer);
  });
  process.send({ ready: true });
  log.debug("Leaving node().");
}

function next(child) {
  log.debug("Entering next().");
  log.debug("Leaving next().");
  return new Promise(function (resolve, reject) {
    const timer = setTimeout(function () {
      reject(new Error('a node did not answer'));
    }, ANSWER_MS);
    child.once('message', function (answer) {
      clearTimeout(timer);
      resolve(answer);
    });
  });
}

function tell(child, act) {
  log.debug("Entering tell(). " + act);
  const answer = next(child);
  child.send({ act: act, args: Array.prototype.slice.call(arguments, 2) });
  log.debug("Leaving tell().");
  return answer;
}

function body(client) {
  log.debug("Entering body().");
  log.debug("Leaving body().");
  return { displayName: 'Gateway', owners: [ALICE], clientId: client };
}

// One made and one refused under 0580.
function oneOf(answers) {
  log.debug("Entering oneOf().");
  const made = answers.filter(function (one) {
    return one.ok;
  });
  const refused = answers.filter(function (one) {
    return !one.ok && one.code === TAKEN;
  });
  log.debug("Leaving oneOf().");
  return made.length === 1 && refused.length === 1;
}

async function races(t, a, b) {
  log.debug("Entering races().");
  const bad = [];
  let last = [];
  for (let i = 0; i < ROUNDS; i += 1) {
    last = await Promise.all([tell(a, 'createClaimed', body('race-' + i)),
                              tell(b, 'createClaimed', body('race-' + i))]);
    // The index every lookup by client reads, over both nodes.
    const held = await Promise.all([tell(a, 'indexed', 'race-' + i),
                                    tell(b, 'indexed', 'race-' + i)]);
    if (!oneOf(last) || held[0].hosts + held[1].hosts !== 1) {
      bad.push(last.concat(held));
    }
  }
  t.check(!bad.length, 'A. two nodes creating a host for one client at ' +
          'once: one is made and the other refused', JSON.stringify(bad));

  const mine = await tell(a, 'createClaimed', body('a-own'));
  const theirs = await tell(b, 'createClaimed', body('b-own'));
  const moved = await Promise.all([
    tell(a, 'updateClaimed', mine.id, { clientId: 'shared' }),
    tell(b, 'updateClaimed', theirs.id, { clientId: 'shared' })]);
  t.check(oneOf(moved), 'B. and two moving a host to one client',
          JSON.stringify([mine, theirs, moved]));
  log.debug("Leaving races().");
}

async function givenBack(t, a, b) {
  log.debug("Entering givenBack().");
  const one = await tell(a, 'createClaimed', body('passed-on'));
  const early = await tell(b, 'createClaimed', body('passed-on'));
  const same = await tell(a, 'updateClaimed', one.id,
    { clientId: 'passed-on', displayName: 'Renamed' });
  const still = await tell(b, 'createClaimed', body('passed-on'));
  const away = await tell(a, 'updateClaimed', one.id, { clientId: 'else' });
  const later = await tell(b, 'createClaimed', body('passed-on'));
  t.check(one.ok && early.code === TAKEN && same.ok &&
          still.code === TAKEN && away.ok && later.ok,
          'C. a client a host lets go of may be another\'s, and not before',
          JSON.stringify([one, early, same, still, away, later]));
  const gone = await tell(b, 'deleteClaimed', later.id);
  const after = await tell(a, 'createClaimed', body('passed-on'));
  t.check(gone.ok && after.ok, 'C. and so may a deleted host\'s',
          JSON.stringify([gone, after]));
  const wrong = await tell(a, 'createClaimed',
    Object.assign(body('unspoilt'), { owners: [] }));
  const right = await tell(b, 'createClaimed', body('unspoilt'));
  t.check(!wrong.ok && wrong.code !== TAKEN && right.ok,
          'C. a host refused for something else keeps no client',
          JSON.stringify([wrong, right]));
  log.debug("Leaving givenBack().");
}

async function unasked(t, a, dir) {
  log.debug("Entering unasked().");
  fs.writeFileSync(path.join(dir, 'down'), '');
  const refused = await tell(a, 'createClaimed', body('unsure'));
  // Every host names an application (#3521), so none is made without a
  // claim: one with no application is refused for that, before it asks.
  const none = await tell(a, 'createClaimed',
    { displayName: 'No client', owners: [ALICE] });
  fs.unlinkSync(path.join(dir, 'down'));
  const then = await tell(a, 'createClaimed', body('unsure'));
  t.check(refused.code === UNSURE && none.code === 'STS-AGENT-0922' &&
          then.ok,
          'D. a claim that cannot be asked for refuses the client',
          JSON.stringify([refused, none, then]));
  log.debug("Leaving unasked().");
}

function merged(t) {
  log.debug("Entering merged().");
  const Hosts = require('../common/agent_hosts').constructor;
  const merge = Hosts.HOST_ROWS.mergeRow;
  const local = Hosts.localStores();
  const hosts = new Hosts(local);
  const id = hosts.create(ADMIN, body('one')).host.id;
  const handle = function (name) {
    return { scope: 's', realm: 'default', key: name, reservation: name };
  };
  const base = Object.assign({}, local.hosts.get(id),
                             { clientClaim: handle('one') });
  // The claim goes with the application (#3521): a host moved to another
  // application takes that one's claim, and a client id cleared under the
  // same application keeps the claim it had.
  const at = function (application, client, rev, claim) {
    return Object.assign({}, base, { application: application,
      clientId: client, clientClaim: claim,
      revs: Object.assign({}, base.revs,
        { application: rev, clientId: rev }) });
  };
  const moved = at('two', 'two', 5, handle('two'));
  const cleared = at('two', '', 6, handle('two'));
  const keyOf = function (row) {
    return (row.clientClaim || {}).key;
  };
  t.check(keyOf(merge(base, moved)) === 'two' &&
          keyOf(merge(moved, base)) === 'two' &&
          keyOf(merge(moved, cleared)) === 'two' &&
          keyOf(merge(cleared, moved)) === 'two' &&
          merge(moved, cleared).clientId === '' &&
          keyOf(merge(base, Object.assign({}, base,
            { displayName: 'x' }))) === 'one',
          'E. a merged host keeps the claim of the application it has');
  log.debug("Leaving merged().");
}

// A realm made again under an earlier one's id is another realm.
async function remade(t) {
  log.debug("Entering remade().");
  const realms = require('../common/realms');
  const Hosts = require('../common/agent_hosts').constructor;
  // The service's own rows, which go with the realm, and an owner that need
  // not be in a directory.
  const local = Hosts.localStores();
  const hosts = new Hosts({ party: local.party,
                            applications: local.applications });
  const codeOf = require('../common/error_codes').codeOf;
  const id = 'hosts-remade';
  const create = function () {
    return realms.run(realms.get(id), function () {
      return hosts.createClaimed(ADMIN, body('kept-name'));
    });
  };
  const made = realms.create({ id: id, name: id });
  const first = await create();
  const second = await create();
  const since = realms.get(id).createdAt;
  realms.remove(id);
  while (Date.now() <= since) {
    await new Promise(setImmediate);
  }
  const again = realms.create({ id: id, name: id });
  try {
    const then = await create();
    const twice = await create();
    t.check(made.ok && first.ok && codeOf(second) === TAKEN && again.ok &&
            then.ok && codeOf(twice) === TAKEN,
            'F. a realm made again under the same id may give the client to ' +
            'a host, and to one only',
            JSON.stringify([made.errors, first, codeOf(second), again.errors,
                            codeOf(then), codeOf(twice)]));
  } finally {
    realms.remove(id);
  }
  log.debug("Leaving remade().");
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-host-client-'));
  const env = Object.assign({}, process.env, { [DIR]: dir,
                                               LOG_LEVEL: 'fatal' });
  delete env.CONFIG_FILE;
  const children = [];
  try {
    for (let i = 0; i < 2; i += 1) {
      children.push(childProcess.fork(__filename, [],
        { cwd: path.join(__dirname, '..'), env: env, silent: true }));
    }
    await Promise.all(children.map(next));
    await races(t, children[0], children[1]);
    await givenBack(t, children[0], children[1]);
    await unasked(t, children[0], dir);
    merged(t);
    await remade(t);
  } finally {
    children.forEach(function (child) {
      child.kill();
    });
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

if (require.main === module && process.env[DIR]) {
  node();
}

module.exports = {
  name: 'agent_hosts_client_nodes',
  describe: 'two processes naming one client for two agent hosts at once: ' +
            'one is refused, and the client is given back (#3028)',
  run: run
};
