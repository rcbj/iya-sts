// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster/cluster.js
//
// ===========================================================================
// SEVERAL CONTAINERS AGAINST ONE STORE: MEMBERSHIP, LEASES AND THE FENCE
// (2026-09-14, #46).
//
// Inside one container the processes agree because the front process
// coordinates its workers over IPC. Between containers the only link was the
// change log, so a second container started, looked healthy and gave wrong
// answers. This module is what a node IS in that picture: a membership row it
// renews, the leases it holds, and the fence every write it makes is held to.
// `cluster/CLAUDE.md` argues all of it; the decisions rcbj made are these:
//
//   * **`cluster.mode` is on by default in product mode on postgres** —
//     `auto` resolves to `active-passive` there and to `off` everywhere else.
//   * **A node without the service lease WAITS BEFORE IT RESTORES ANYTHING OR
//     BINDS ANYTHING.** It joins, heartbeats, and asks for the lease on every
//     beat; nothing it holds in memory is the store's until it has it.
//   * **Every write is fenced, and a node that has lost its right to write
//     exits.** The check is inside the transaction (`persistence_postgres.js`,
//     `checkFence()`), and a node whose membership cannot be renewed within its
//     lifetime exits on its own rather than waiting to be told.
//   * **Active-active is the goal**, and it refuses to start while any
//     capability in `cluster_capabilities.js` is missing and not accepted.
//
// ---------------------------------------------------------------------------
// WHO IS A NODE. A CONTAINER, NOT A PROCESS.
//
// The front process joins and heartbeats. Its request workers are the same
// node: `forkEnvironment()` hands them the node id and the service lease's
// token through the fork's environment (neither is a secret — each is useless
// without the database credential), `attach()` installs the same fence in
// them, and they never heartbeat. A worker whose writes are fenced exits with
// the front process's reason; the front process's own heartbeat will have
// found the same thing.
//
// ---------------------------------------------------------------------------
// WHERE IT RUNS. `persistence.js` calls `gate()` the moment the store is open
// and BEFORE the keystore, the minted journal, the used-assertion history or a
// single restored row are touched — so an active-passive standby has nothing
// armed that could write. `common/service_state.ts` calls `agree()` once the
// keystore is open, because the fingerprint is keyed by the key-encryption key.
//
// A LIBRARY (rule 3): no route. It requires config, mode, the capability table,
// the error-code table, `common/crypto` and node builtins, and is handed its
// driver.
// ===========================================================================

const bunyan = require('bunyan');
const os = require('os');
const { AsyncLocalStorage } = require('async_hooks');
const config = require('../common/config');
// The one place this service hashes and draws random values (#453). A leaf
// over `config`, so this require cannot close a cycle.
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
// Which persistence modes are a database (#677). A LEAF.
const storeModes = require('../persistence/store_modes');
const capabilities = require('./cluster_capabilities');
// A leaf requiring only `config` and `error_codes` (rule 3ap), so this adds
// nothing to what loads before the store's gate.
const cacheRegistry = require('../common/cache_registry');
// This thread's identity (#364); see common/worker_channel.ts.
const WorkerChannel = require('../common/worker_channel');

const log = bunyan.createLogger({ name: 'sts-cluster' });
config.registerLogger(log);

// The environment a request worker is forked with. Internal names, so an
// operator's environment can never make a front process believe it is a
// worker of somebody else's node.
const ENV_NODE = 'STS_CLUSTER_INTERNAL_NODE_ID';
const ENV_SERVICE_TOKEN = 'STS_CLUSTER_INTERNAL_SERVICE_TOKEN';
const ENV_MODE = 'STS_CLUSTER_INTERNAL_MODE';
// THIS START OF THE NODE, clustered or not (#1590): a front process's own,
// handed to its request workers, so a record of who is running something
// can be told from a start that has gone. Only a request worker reads it.
const ENV_START = 'STS_CLUSTER_INTERNAL_START_ID';
// AND EACH WORKER THREAD'S OWN RUN (#2825): a start lives as long as its
// front process, and a worker thread can die under a front that lives on.
// The pool hands each thread a run id of its own under this name.
const ENV_THREAD_RUN = 'STS_CLUSTER_INTERNAL_THREAD_RUN';

// The one lease active-passive mode is about.
/**
 * The name of the service lease, the one lease active-passive mode is about.
 */
const SERVICE_LEASE = 'service';

// The settings every node must hold the same value of, or two nodes answer the
// same request two ways. Keyed-digested under the KEK — several are passwords.
// `cluster/CLAUDE.md` says why each is here.
/**
 * The settings every node must hold the same value of; agree() compares a
 * keyed digest of them across live nodes.
 */
const AGREEMENT_SETTINGS = [
  'global.mode', 'global.https', 'global.publicBaseUrl',
  'global.mtlsBaseUrl',
  'persistence.mode', 'keys.source', 'keys.kidFormat',
  'oauth2.rfc9700', 'oauth2.oauth21', 'spiffe.trustDomain',
  'krb5.realm', 'krb5.krbtgtPassword', 'krb5.servicePassword',
  'krb5.servicePrincipal', 'krb5.serviceSalt', 'krb5.kvno', 'krb5.enctypes',
  'krb5.domainSid', 'krb5.userPassword', 'krb5.personKeys',
  // How many realms the cluster may hold (#368). Two nodes that disagree
  // would accept creates the other refuses. common/CLAUDE.md argues it.
  'realms.maxCount'
];

let driver = null;
let resolved = null;          // { mode, why }
let nodeId = '';
// The id `gate()` will join under, chosen early by `plannedNodeId()` (#617).
let plannedId = '';
// This start's id (`startId()`).
let ownStartId = '';
let role = 'none';            // 'front' | 'worker' | 'none'
let joinedAt = 0;
let heartbeatTimer = null;
let lastRenewOk = 0;          // monotonic ms of the last successful renewal
let heartbeatFailures = 0;
let lastHeartbeatError = '';
// The longest this node's heartbeat has run LATE because its event loop was
// busy, and when: `{ ms, atMono }`. See scheduleHeartbeat().
let lastStall = null;
// When the pending heartbeat timer is due (monotonic ms). A timer still
// pending well past this is a loop that could not run it.
let heartbeatDueMono = 0;
// A beat whose statement has not come back (#770). The next timer is armed
// whether or not it has, and it does not start a second statement on the
// one liveness connection.
let heartbeatInFlight = false;
// The contention a beat started after its renewal, while it runs, or null
// (#770's review). It is NOT part of the beat: a lease asked for can wait
// on another node's writes, and a beat that waited with it was a renewal
// that never settled. One at a time, so beats do not stack asks.
let contending = null;
// Bumped by reset(), so a beat that settles after a test's reset cannot
// clear the next test's in-flight flag.
let heartbeatEpoch = 0;
// The leases whose takeover is waiting for the previous holder's writes,
// so STS-CLUSTER-0165 is said once per wait and not once per beat.
const pendingTakeovers = new Set();
let stopping = false;
let fingerprint = '';
// name -> token, for the leases this node holds.
const held = new Map();
// Roles some module wants led: name -> { onGain, onLose }.
const roles = new Map();
// A lease-guarded write in progress: `{ leases: [{ name, token }] }`.
const leaseContext = new AsyncLocalStorage();
// Replaced by tests. An exit is the only safe answer in a real node.
let exitProcess = function (code) {
  process.exit(code);
};

function monotonicMs() {
  log.debug("Entering monotonicMs().");
  log.debug("Leaving monotonicMs().");
  return Number(process.hrtime.bigint() / 1000000n);
}

function heartbeatMs() {
  log.debug("Entering heartbeatMs().");
  log.debug("Leaving heartbeatMs().");
  return Math.max(250, Number(config.value('cluster.heartbeatMs')));
}

function ttlMs() {
  log.debug("Entering ttlMs().");
  log.debug("Leaving ttlMs().");
  return Math.max(3 * heartbeatMs(),
                  Number(config.value('cluster.nodeTtlMs')));
}

/**
 * Returns this node's stable name: `cluster.nodeName`, or the host name.
 *
 * @returns the name
 */
function nodeName() {
  log.debug("Entering nodeName().");
  const configured = String(config.value('cluster.nodeName') || '').trim();
  log.debug("Leaving nodeName().");
  return configured || os.hostname();
}

// ---------------------------------------------------------------------------
// WHAT MODE THIS NODE IS IN, and the refusals that are about configuration
// rather than about other nodes. Pure: reads settings and answers.
// ---------------------------------------------------------------------------
/**
 * Resolves the cluster mode from the settings, without contacting the store.
 *
 * A request worker inherits its node's mode from the fork environment.
 * @returns `mode` with `why`, or `mode` with `refused`, a message carrying its
 *   error code, when the configuration cannot cluster
 */
function resolve() {
  log.debug("Entering resolve().");
  // A worker is whatever its node is. Reading the setting again could only
  // disagree with the process that forked it.
  if (process.env[ENV_MODE]) {
    log.debug("Leaving resolve(). Inherited.");
    return { mode: process.env[ENV_MODE], why: 'inherited from the node' };
  }
  const configured = String(config.value('cluster.mode') || 'auto');
  const store = String(config.value('persistence.mode') || 'memory');
  const product = String(config.value('global.mode')) === 'product';
  if (configured === 'off') {
    log.debug("Leaving resolve(). Off.");
    return { mode: 'off', why: 'cluster.mode is off' };
  }
  if (configured === 'auto') {
    if (product && storeModes.isDatabase(store)) {
      log.debug("Leaving resolve(). Auto: active-passive.");
      return { mode: 'active-passive',
               why: 'cluster.mode is auto, and this is product mode on a ' +
                    'database store' };
    }
    log.debug("Leaving resolve(). Auto: off.");
    return { mode: 'off',
             why: 'cluster.mode is auto, which is off outside product mode ' +
                  'on a database store' };
  }
  if (!storeModes.isDatabase(store)) {
    log.debug("Leaving resolve(). Refused: no database store.");
    return { mode: configured, refused: errorCodes.tag('STS-CLUSTER-0007') +
             'cluster.mode is "' + configured + '" and persistence.mode is "' +
             store + '". Only a database store (postgres, or mariadb) can ' +
             'hold a membership table, leases and atomic claims that several ' +
             'containers agree on. Set persistence.mode=postgres, or ' +
             'cluster.mode=off for one node.' };
  }
  if (configured === 'active-active' &&
      String(config.value('keys.source')) !== 'persisted' &&
      !(String(config.value('keys.source')) === 'auto' && product)) {
    log.debug("Leaving resolve(). Refused: no persisted keys.");
    return { mode: configured, refused: errorCodes.tag('STS-CLUSTER-0008') +
             'cluster.mode is active-active and keys are not persisted under ' +
             'an operator key-encryption key (keys.source=' +
             config.value('keys.source') + ', global.mode=' +
             config.value('global.mode') + '). Every node has to sign with ' +
             'the same keys and open the same sealed rows, and a key ' +
             'generated per process — or a key-encryption key generated per ' +
             'container, which is what development mode shares between its ' +
             'own workers — is a different key on every node.' };
  }
  // ONE NAME FOR THE CLUSTER (2026-09-14). Every issuer a client verifies —
  // a token's `iss`, the management API's audience, a Shared Signals stream's
  // `iss` — is `global.publicBaseUrl` where it is set and the address the
  // request came in on where it is not. Behind a load balancer that is a
  // different name per node, or per client, and the settings agreement cannot
  // catch it: an empty value is the SAME value on every node. So active-active
  // is refused without one (`ssf/CLAUDE.md`, *Several nodes*, argued it).
  // Active-passive is not: one node serves at a time, so the name a request
  // derives is at least one node's answer to every request.
  if (configured === 'active-active' &&
      !String(config.value('global.publicBaseUrl') || '').trim()) {
    log.debug("Leaving resolve(). Refused: no public base URL.");
    return { mode: configured, refused: errorCodes.tag('STS-CLUSTER-0026') +
             'cluster.mode is active-active and global.publicBaseUrl is ' +
             'empty. Every node must issue under ONE name — the address ' +
             'clients reach the cluster at (the load balancer) — or a token ' +
             'minted on one node names an issuer and an audience the next ' +
             'node does not answer to. Set global.publicBaseUrl ' +
             '(STS_PUBLIC_BASE_URL) to that address on every node.' };
  }
  // A CLUSTER WHOSE NODES DO NOT SHARE WHAT THEY MINT IS NOT ONE (2026-09-14).
  // `persistence.minted` off keeps sessions, pending sign-ins, codes and tokens
  // in each node's memory, and every cross-node hop of every browser flow
  // then fails — measured by the suite's `cluster` mode before the fourth arm
  // of persistence_minted.js's enabled() existed. The capability table cannot
  // see it (every capability is provided; the state they act on is simply not
  // there), so it is refused here, by the setting that causes it.
  if (!config.value('persistence.minted')) {
    log.debug("Leaving resolve(). Refused: minted state not persisted.");
    return { mode: configured, refused: errorCodes.tag('STS-CLUSTER-0040') +
             'cluster.mode is ' + configured + ' and persistence.minted is ' +
             'off, so every node would keep its own sessions, pending ' +
             'sign-ins, codes and tokens and a flow whose hops land on two ' +
             'nodes would fail. Turn persistence.minted on, or run one node ' +
             'with cluster.mode=off.' };
  }
  log.debug("Leaving resolve(). " + configured + ".");
  return { mode: configured, why: 'cluster.mode is ' + configured };
}

/**
 * Returns this node's cluster mode: 'off', 'active-passive' or
 * 'active-active'.
 *
 * @returns the mode
 */
function mode() {
  log.debug("Entering mode().");
  log.debug("Leaving mode().");
  return resolved ? resolved.mode : resolve().mode;
}

/**
 * Says whether this process is clustered: a mode other than off, a driver
 * and a node id.
 *
 * @returns true when clustered
 */
function enabled() {
  log.debug("Entering enabled().");
  log.debug("Leaving enabled().");
  return mode() !== 'off' && !!driver && !!nodeId;
}

/**
 * Says whether the cluster mode is active-active.
 *
 * @returns true in active-active mode
 */
function isActiveActive() {
  log.debug("Entering isActiveActive().");
  log.debug("Leaving isActiveActive().");
  return mode() === 'active-active';
}

// ---------------------------------------------------------------------------
// FAIL-STOP. Every path that finds this node may no longer act as one comes
// here, logs FATAL with its code, and exits. The exit is not negotiable: a
// process that keeps running after losing its membership serves from a copy
// nobody else believes in and retries its writes on every change.
// ---------------------------------------------------------------------------
function failStop(code, message) {
  log.debug("Entering failStop().");
  if (stopping) {
    log.debug("Leaving failStop(). Already stopping.");
    return;
  }
  stopping = true;
  if (heartbeatTimer) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  log.fatal(errorCodes.tag(code) + 'cluster: node ' + nodeId + ' (' +
            nodeName() + ') is EXITING. ' + message);
  log.debug("Leaving failStop().");
  exitProcess(1);
}

// The fence the driver checks inside every transaction. The service lease is
// in it in active-passive mode; a lease-guarded write adds its own.
function fenceFor() {
  log.debug("Entering fenceFor().");
  if (!nodeId || mode() === 'off') {
    log.debug("Leaving fenceFor(). None.");
    return null;
  }
  // NOT BEFORE THE ROW EXISTS. The join itself is a transaction, and a fence
  // asking for a membership row inside the statement that writes it fences
  // every node on its first write. A front process has joined once `joinedAt`
  // is set; a worker is forked by a node that already had.
  if (role === 'front' && !joinedAt) {
    log.debug("Leaving fenceFor(). Not joined yet.");
    return null;
  }
  const leases = [];
  if (mode() === 'active-passive' && held.has(SERVICE_LEASE)) {
    leases.push({ name: SERVICE_LEASE, token: held.get(SERVICE_LEASE) });
  }
  const context = leaseContext.getStore();
  if (context && Array.isArray(context.leases)) {
    context.leases.forEach(function (one) {
      leases.push(one);
    });
  }
  log.debug("Leaving fenceFor().");
  return { nodeId: nodeId, leases: leases };
}

// What the driver calls when a transaction is fenced. A lease that only
// guarded ONE operation (an active-active role) fails that operation; losing
// the membership, or the service lease in active-passive mode, is fatal.
function whenFenced(err) {
  log.debug("Entering whenFenced().");
  const message = String((err && err.message) || err);
  const lost = (err && err.lost) || [];
  const serviceLost = lost.some(function (one) {
    return one.name === SERVICE_LEASE;
  });
  if (err && err.reason === 'lease' && !serviceLost) {
    log.warn('cluster: a write guarded by ' + lost.map(function (l) {
      return l.name + '@' + l.token;
    }).join(', ') + ' was fenced; the operation fails and this node stays ' +
             'up: ' + message);
    lost.forEach(function (one) {
      if (held.get(one.name) === Number(one.token)) {
        held.delete(one.name);
      }
    });
    log.debug("Leaving whenFenced(). One operation.");
    return;
  }
  log.debug("Leaving whenFenced(). Fatal.");
  // A write fenced for the membership is usually the FIRST thing to find a
  // stall out — work queued behind the stall writes before the overdue timer
  // gets its turn — so an overdue pending timer is measured here too.
  if (heartbeatTimer && err && err.reason === 'node') {
    noteLateness(monotonicMs() - heartbeatDueMono);
  }
  failStop('STS-CLUSTER-0011', 'A write was fenced: ' + message +
           stallClause());
}

function install(theDriver) {
  log.debug("Entering install().");
  driver = theDriver;
  if (driver && typeof driver.setFence === 'function') {
    driver.setFence(fenceFor, whenFenced);
  }
  log.debug("Leaving install().");
}

// ---------------------------------------------------------------------------
// THE GATE. Called by `persistence.js` with the open driver, before anything
// is restored. Resolves when this node may proceed; rejects with a refusal
// the service turns into a non-zero exit.
// ---------------------------------------------------------------------------
/**
 * Decides, before anything is restored, whether this node may proceed:
 * refuses a configuration that cannot cluster, refuses active-active while a
 * capability is missing, joins, and in active-passive mode waits for the
 * service lease. A request worker attaches to its node instead.
 *
 * @param theDriver - the open store driver
 * @returns a promise of `{ mode, nodeId }`, or `{ mode: 'off' }`; it rejects
 *   with a refusal the service turns into a non-zero exit
 */
function gate(theDriver) {
  log.debug("Entering gate().");
  resolved = resolve();
  if (resolved.refused) {
    log.debug("Leaving gate(). Refused by configuration.");
    return Promise.reject(new Error(resolved.refused));
  }
  if (resolved.mode === 'off') {
    log.info('cluster: off (' + resolved.why + '). This process coordinates ' +
             'with others only through the change log, which is correct for ' +
             'one container and NOT for several.');
    log.debug("Leaving gate(). Off.");
    return Promise.resolve({ mode: 'off' });
  }
  if (!theDriver || typeof theDriver.joinCluster !== 'function') {
    log.debug("Leaving gate(). The driver cannot cluster.");
    return Promise.reject(new Error(errorCodes.tag('STS-CLUSTER-0007') +
      'cluster.mode resolved to ' + resolved.mode + ' and the open store has ' +
      'no cluster functions.'));
  }
  if (process.env.STS_REQUEST_WORKER && process.env[ENV_NODE]) {
    log.debug("Leaving gate(). A worker attaches.");
    return attach(theDriver);
  }
  if (resolved.mode === 'active-active') {
    const verdict = capabilities.report();
    if (verdict.unknownAccepted.length) {
      log.warn('cluster: cluster.acceptMissingCapabilities names ' +
               verdict.unknownAccepted.join(', ') + ', which this build does ' +
               'not know. They accept nothing.');
    }
    if (!verdict.ready) {
      log.debug("Leaving gate(). Active-active refused.");
      return Promise.reject(new Error(errorCodes.tag('STS-CLUSTER-0009') +
        'cluster.mode is active-active and this build does not yet provide ' +
        verdict.missing.length + ' capabilit' +
        (verdict.missing.length === 1 ? 'y' : 'ies') + ' that mode depends ' +
        'on: ' + verdict.missing.join(', ') + '. Each is a way two nodes give ' +
        'different answers — /admin/cluster and cluster/cluster_capabilities.js ' +
        'describe them. Run active-passive (cluster.mode=auto in product ' +
        'mode), or name the ones you accept in ' +
        'cluster.acceptMissingCapabilities.'));
    }
    if (verdict.acceptedMissing.length) {
      log.warn(errorCodes.tag('STS-CLUSTER-0020') + 'cluster: active-active ' +
               'with ' + verdict.acceptedMissing.length + ' capabilit' +
               (verdict.acceptedMissing.length === 1 ? 'y' : 'ies') +
               ' accepted as MISSING: ' +
               verdict.acceptedMissing.join(', ') + '. Each is a known way ' +
               'the nodes of this cluster disagree.');
    }
  }
  install(theDriver);
  role = 'front';
  // The id the origin claim was taken under, when one was planned (#617).
  nodeId = plannedId || stsCrypto.randomUuid();
  plannedId = '';
  log.debug("Leaving gate(). Joining.");
  return join().then(function () {
    if (resolved.mode === 'active-passive') {
      return waitForServiceLease();
    }
    return null;
  }).then(function () {
    // THE WORKERS INHERIT THIS. Set on the process environment rather than
    // threaded into `request_pool.js`, because that module forks with
    // `Object.assign({}, process.env, …)` and every child this process makes
    // from here on is a process of this node.
    process.env[ENV_NODE] = nodeId;
    process.env[ENV_MODE] = resolved.mode;
    if (held.has(SERVICE_LEASE)) {
      process.env[ENV_SERVICE_TOKEN] = String(held.get(SERVICE_LEASE));
    }
    return { mode: resolved.mode, nodeId: nodeId };
  });
}

function join() {
  log.debug("Entering join().");
  const node = {
    nodeId: nodeId, name: nodeName(), mode: resolved.mode,
    version: versionString(), fingerprint: '', ttlMs: ttlMs(),
    info: nodeInfo()
  };
  log.debug("Leaving join().");
  return driver.joinCluster(node).then(function (answer) {
    if (!answer.joined) {
      throw new Error(errorCodes.tag('STS-CLUSTER-0002') + 'cluster: this ' +
        'node (' + resolved.mode + ') was refused membership: ' +
        describeDiffering(answer.differing) + '. Every node against one store ' +
        'must run the same cluster mode.');
    }
    joinedAt = Date.now();
    lastRenewOk = monotonicMs();
    log.info('cluster: node ' + nodeId + ' (' + node.name + ') joined in ' +
             resolved.mode + ' mode; ' + answer.live + ' other live ' +
             'node(s). Heartbeat every ' + heartbeatMs() + 'ms, lifetime ' +
             ttlMs() + 'ms by the database clock.');
    scheduleHeartbeat();
    scheduleCacheReport();
  });
}

function describeDiffering(rows) {
  log.debug("Entering describeDiffering().");
  log.debug("Leaving describeDiffering().");
  return (rows || []).map(function (row) {
    return row.name + ' (' + row.nodeId + ', ' + row.mode + ', ' +
           (row.version || 'unknown version') + ')';
  }).join('; ');
}

function versionString() {
  log.debug("Entering versionString().");
  try {
    const version = require('../common/version');
    const v = version.load();
    log.debug("Leaving versionString().");
    return String((v && v.version) || '');
  } catch (e) {
    log.debug("Caught in versionString(): " + ((e && e.message) || e));
    log.debug("Leaving versionString(). Unknown.");
    return '';
  }
}

// HOW MANY PROCESSES ANSWER REQUESTS ON THIS NODE, for the row below. A LAZY
// require, for `versionString()`'s reason and one of its own: this module is
// loaded before the request pool and is called from inside the store's own
// gate, and a require at the top of the file would pull the keystore in there
// — which is exactly what `gate()` exists to happen after. By the first
// heartbeat the pool is in node's module cache, so this costs a lookup; a
// build that cannot reach it reports nothing rather than failing a heartbeat.
function requestWorkerCount() {
  log.debug("Entering requestWorkerCount().");
  try {
    const stats = require('../common/request_pool').stats();
    log.debug("Leaving requestWorkerCount().");
    return Number(stats.running) || 0;
  } catch (e) {
    log.debug("Caught in requestWorkerCount(): " + ((e && e.message) || e));
    log.debug("Leaving requestWorkerCount(). Unknown.");
    return 0;
  }
}

// WHAT THIS NODE TELLS THE OTHERS ABOUT ITSELF. The membership row's `info` is
// the ONLY channel there is: another node reads the row and cannot ask this
// process anything, so whatever an operator needs on `/admin/cluster`'s member
// list has to be in here. What is in it is where the container is (host, port
// and pid — which is how an operator finds the log), how long this process has
// been up, how many processes answer requests here, and how long the event
// loop was blocked the LAST time a heartbeat ran late — the same number
// `status()` reports as `lastStallMs` — because a stall is what makes a
// heartbeat late and is invisible from every other node (`STS-CLUSTER-0025`;
// `cluster/CLAUDE.md`, *A node's thread and its lifetime*).
//
// IT IS WRITTEN ON THE JOIN AND ON EVERY HEARTBEAT, so everything here is
// cheap and nothing here grows: a member that cost a query would put that
// query on the heartbeat that a node's life depends on.
function nodeInfo() {
  log.debug("Entering nodeInfo().");
  log.debug("Leaving nodeInfo().");
  return { pid: process.pid, host: os.hostname(),
           port: config.value('global.port'),
           uptimeMs: Math.round(process.uptime() * 1000),
           workers: requestWorkerCount(),
           lastStallMs: lastStall ? lastStall.ms : 0,
           caches: cacheReport,
           listenerCertificates: listenerCertificates.slice(0) };
}

// ---------------------------------------------------------------------------
// THE CERTIFICATES THIS NODE'S MAIN PORT PRESENTS, FOR THE OTHER NODES' SAML
// METADATA (#248).
//
// The SAML identity provider's metadata publishes the TLS certificate its back
// channel presents, so a service provider can authenticate artifact
// resolution and the attribute query from metadata. EACH NODE PRESENTS A LEAF
// OF ITS OWN — over its own listener key, under the hierarchy the cluster
// agrees on (`tls/CLAUDE.md`) — and a service provider behind a balancer
// reaches whichever node it reaches, so a document naming only the node that
// served it would authenticate one node in N. The membership row's `info` is
// the channel between nodes (above), so each node's leaves ride on its
// heartbeat, and `listenerCertificatesOfLiveNodes()` reads them back out of
// the last state read — at most a heartbeat behind, like every other member
// figure. Public material: base64 DER, no key. `server.js` sets it when the
// main port binds as HTTPS and again whenever the listener is re-issued.
// ---------------------------------------------------------------------------
let listenerCertificates = [];

/**
 * Sets the main port's listener certificates this node publishes on its
 * membership row.
 *
 * @param pems - the certificates, PEM
 */
function setListenerCertificates(pems) {
  log.debug("Entering setListenerCertificates().");
  listenerCertificates = (Array.isArray(pems) ? pems : []).map(function (pem) {
    return String(pem || '').replace(/-----(BEGIN|END) CERTIFICATE-----/g, '')
      .replace(/\s+/g, '');
  }).filter(function (b64) {
    return !!b64;
  });
  log.debug("Leaving setListenerCertificates(). " +
            listenerCertificates.length + ".");
}

// Every live node's leaves, as base64 DER, this node's own among them once
// its row has been read; empty with no cluster. A node that left, or whose
// heartbeat lapsed, is not presenting anything a balancer sends traffic to.
/**
 * Returns every live node's listener certificates from the last state read.
 *
 * @returns the certificates as base64 DER; empty when not clustered
 */
function listenerCertificatesOfLiveNodes() {
  log.debug("Entering listenerCertificatesOfLiveNodes().");
  if (!enabled()) {
    log.debug("Leaving listenerCertificatesOfLiveNodes(). No cluster.");
    return [];
  }
  const last = snapshot().state;
  const now = (last && Number(last.now)) || Date.now();
  const out = [];
  ((last && last.nodes) || []).forEach(function (node) {
    if (!node || node.leftAt || !(Number(node.expiresAt) > now)) {
      return;
    }
    const certs = (node.info && node.info.listenerCertificates) || [];
    (Array.isArray(certs) ? certs : []).forEach(function (b64) {
      if (typeof b64 === 'string' && b64 && out.indexOf(b64) < 0) {
        out.push(b64);
      }
    });
  });
  log.debug("Leaving listenerCertificatesOfLiveNodes(). " + out.length +
            ".");
  return out;
}

// ---------------------------------------------------------------------------
// WHAT THIS NODE'S CACHES HOLD, FOR THE OTHER NODES' /admin/caches
// (2026-09-18). The membership row's `info` is the only channel between
// nodes (above), so a node's cache figures ride on it: the compact
// `cacheRegistry.snapshot()` — about sixty bytes a store and nothing that
// grows with a store — which another node's Caches page reads out of
// `snapshot()`'s member list. No request crosses between nodes to get it,
// which is why it needed no new plumbing.
//
// IT IS COMPUTED BY A JOB OF ITS OWN, NOT ON THE HEARTBEAT. A snapshot
// counts every registered store (and lists the few it cannot count, #704's
// `tallyOf()` in `common/cache_registry.js`), and the heartbeat is what a
// node's life depends on (the paragraph above `nodeInfo()`): so the
// heartbeat only attaches the last one taken, and the count happens every
// CACHE_REPORT_MS (the scheduler job below), first at the join. What another
// node shows is therefore up to that old plus a heartbeat, and the page says
// how old.
// ---------------------------------------------------------------------------
const ClusterProperties = require('./properties');
const CACHE_REPORT_MS = ClusterProperties.CACHE_REPORT_MS;
const CACHE_REPORT_JOB = 'cluster.cache-report';
let cacheReport = null;

function refreshCacheReport() {
  log.debug("Entering refreshCacheReport().");
  try {
    cacheReport = cacheRegistry.snapshot();
  } catch (e) {
    // A report that cannot be taken costs the other nodes this node's cache
    // figures, never a heartbeat; the last one taken stays.
    log.debug("Caught in refreshCacheReport(): " + ((e && e.message) || e));
  }
  log.debug("Leaving refreshCacheReport().");
}

// The job's form (#704): the same report, taken without holding the loop.
function refreshCacheReportAsync() {
  log.debug("Entering refreshCacheReportAsync().");
  log.debug("Leaving refreshCacheReportAsync().");
  return cacheRegistry.snapshotAsync().then(function (taken) {
    cacheReport = taken;
  }, function (e) {
    // refreshCacheReport()'s reason: the last report taken stays.
    log.debug("Caught in refreshCacheReportAsync(): " +
              ((e && e.message) || e));
  });
}

// THE WALK IS A SCHEDULER JOB (#49 P5): `cluster.cache-report`, a QUIET
// PER-PROCESS job every CACHE_REPORT_MS — it reads this process's own stores,
// which no other process can — off everywhere but a front process that has
// joined. The first snapshot is taken at the join itself, so a node's figures
// are on its very first heartbeat. `scheduler.ts` requires this module, so
// this requires it lazily, at the join, when both are loaded.
function scheduleCacheReport() {
  log.debug("Entering scheduleCacheReport().");
  if (stopping || role !== 'front') {
    log.debug("Leaving scheduleCacheReport(). Not reporting.");
    return;
  }
  refreshCacheReport();
  const scheduler = require('./scheduler');
  if (scheduler.job(CACHE_REPORT_JOB)) {
    log.debug("Leaving scheduleCacheReport(). Registered.");
    return;
  }
  scheduler.register({
    id: CACHE_REPORT_JOB,
    title: 'Cluster cache report',
    describe: 'Takes this node\'s cache and replay-store snapshot, which its ' +
              'heartbeat carries to /admin/caches on every other node.',
    owner: 'cluster/cluster.js',
    kind: 'per-process', quiet: true,
    everyMs: function () {
      return CACHE_REPORT_MS;
    },
    off: function () {
      return stopping || role !== 'front' || !nodeId
        ? 'this process is not a joined front process' : '';
    },
    // COUNTED IN SLICES (#704): `snapshotAsync()` tallies rather than lists
    // and yields between stores, so the front process's listeners wait for
    // one slice of the report, never the whole of it.
    run: function () {
      return refreshCacheReportAsync().then(function () {
        return { taken: !!cacheReport };
      });
    }
  });
  log.debug("Leaving scheduleCacheReport(). On the scheduler.");
}

// Nothing to stop: the job is off once this process is stopping.
function stopCacheReport() {
  log.debug("Entering stopCacheReport().");
  log.debug("Leaving stopCacheReport().");
}

// A worker of this node: no row of its own and no heartbeat, the same fence.
function attach(theDriver) {
  log.debug("Entering attach().");
  install(theDriver);
  role = 'worker';
  nodeId = String(process.env[ENV_NODE]);
  const token = Number(process.env[ENV_SERVICE_TOKEN] || 0);
  if (token) {
    held.set(SERVICE_LEASE, token);
  }
  if (resolved.mode === 'active-passive' && !token) {
    log.debug("Leaving attach(). No service token.");
    return Promise.reject(new Error(errorCodes.tag('STS-CLUSTER-0021') +
      'cluster: a request worker of an active-passive node was forked ' +
      'without the service lease\'s token.'));
  }
  log.info('cluster: request worker ' + WorkerChannel.processTag() +
           ' attached to node ' +
           nodeId + ' (' + resolved.mode + ').');
  // READ THE MEMBERSHIP NOW, NOT ON THE FIRST PAGE THAT ASKS (2026-09-18).
  // A worker has no heartbeat, so the only thing that ever read the member
  // list in one was `snapshot()`, on demand — and a synchronous page cannot
  // wait for the read it starts, so the FIRST `/admin/cluster` a worker drew
  // had no members on it, and so did `GET /admin-api/cluster`. On testidp,
  // with a surface worker behind `/admin` and requests spread over workers,
  // that was a page saying a healthy three-node cluster had no membership.
  // Not awaited: `refreshState()` keeps what it had on a failure and logs it,
  // and attaching must not wait on a query that only feeds a report.
  refreshState();
  log.debug("Leaving attach().");
  return Promise.resolve({ mode: resolved.mode, nodeId: nodeId,
                           worker: true });
}

// ---------------------------------------------------------------------------
// THE HEARTBEAT. One statement renews the row and every lease this node holds.
// ---------------------------------------------------------------------------
function scheduleHeartbeat() {
  log.debug("Entering scheduleHeartbeat().");
  if (heartbeatTimer || stopping) {
    log.debug("Leaving scheduleHeartbeat().");
    return;
  }
  heartbeatDueMono = monotonicMs() + heartbeatMs();
  heartbeatTimer = setTimeout(function () {
    heartbeatTimer = null;
    // A fail-stop between the arming and the fire must not arm another.
    if (stopping) {
      return;
    }
    noteLateness(monotonicMs() - heartbeatDueMono);
    // THE NEXT BEAT IS ARMED HERE, before this one settles (#770). A
    // renewal that waits on a lock used to be the whole lifetime: the
    // promise never settled, so this timer was never armed again, and
    // STS-CLUSTER-0003 — which lives in the rejection — was never logged.
    // The lifetime is now spent on beats that are seen.
    scheduleHeartbeat();
    if (heartbeatInFlight) {
      noteUnsettledRenewal();
      return;
    }
    const epoch = heartbeatEpoch;
    heartbeatInFlight = true;
    // The renewal is the beat; the contention it asks for runs beside the
    // next one (#770's review). A takeover may wait on the old holder's
    // writes, and a beat that waited with it was in flight for as long,
    // so the next beats were skipped and the node that was taking over
    // exited (STS-CLUSTER-0004).
    renew().then(function (member) {
      if (epoch === heartbeatEpoch) {
        heartbeatInFlight = false;
        if (member) {
          contendOnce();
        }
      }
    }, function (e) {
      if (epoch === heartbeatEpoch) {
        heartbeatInFlight = false;
      }
      log.debug("Caught in scheduleHeartbeat(): " + ((e && e.message) || e));
    });
  }, heartbeatMs());
  if (heartbeatTimer.unref) {
    heartbeatTimer.unref();
  }
  log.debug("Leaving scheduleHeartbeat().");
}

// A beat was still running when the next was due. Logged as a heartbeat
// that did not land (STS-CLUSTER-0003); the failure count stays with the
// statement that actually fails, so one hung query is not counted twice
// and does not exit early. Past the lifetime, the node exits as a renewal
// that never landed (STS-CLUSTER-0004), hung query or not.
function noteUnsettledRenewal() {
  log.debug("Entering noteUnsettledRenewal().");
  const since = monotonicMs() - lastRenewOk;
  if (since >= ttlMs() - heartbeatMs()) {
    failStop('STS-CLUSTER-0004', 'It has not renewed its membership for ' +
             since + 'ms against a lifetime of ' + ttlMs() +
             'ms (the previous renewal has not finished). The other nodes ' +
             'may already treat it as dead and take over its leases.');
    log.debug("Leaving noteUnsettledRenewal(). Past the lifetime.");
    return;
  }
  lastHeartbeatError = 'the previous renewal has not finished';
  log.warn(errorCodes.tag('STS-CLUSTER-0003') + 'cluster: a heartbeat has ' +
           'not landed (the previous renewal is still running); ' + since +
           'ms since the last renewal, ' + (ttlMs() - since) +
           'ms of lifetime left.');
  log.debug("Leaving noteUnsettledRenewal().");
}

// ---------------------------------------------------------------------------
// A HEARTBEAT THAT DID NOT RUN IS NOT A HEARTBEAT THAT FAILED — AND THE
// DIFFERENCE CHANGES WHAT IS SAID, NOT WHAT IS DONE (2026-09-14).
//
// The timer is a JavaScript timer, so a synchronous computation on this
// thread holds it: a burst of realm key generations measured at 7.7s did, and
// the node's row expired by the database's clock while nothing here ran. On
// the next turn the heartbeat's UPDATE (or a fenced write, which usually comes
// first) found the row dead and the node exited, which is RIGHT — while it
// was stalled another node could have taken its leases, and a stall is
// indistinguishable from a partition to everybody else. What was wrong was the
// sentence: `STS-CLUSTER-0011` said the row "has expired or been left", which
// sends an operator to the database and the network rather than to the CPU.
//
// So the lateness of every beat is measured against the monotonic clock, a
// stall of a heartbeat or more is logged when it happens (`STS-CLUSTER-0025`),
// and the fail-stop messages name the stall when one was the likely cause. The
// fence itself is untouched: it is the database clock's, and the only thing
// that keeps two nodes from both believing they hold a lease.
// ---------------------------------------------------------------------------
function noteLateness(lateMs) {
  log.debug("Entering noteLateness().");
  if (!(lateMs >= heartbeatMs())) {
    log.debug("Leaving noteLateness(). On time.");
    return;
  }
  lastStall = { ms: lateMs, atMono: monotonicMs() };
  log.warn(errorCodes.tag('STS-CLUSTER-0025') + 'cluster: this node\'s ' +
           'heartbeat ran ' + lateMs + 'ms late — the event loop was busy ' +
           'and nothing on it ran, the heartbeat included. The membership ' +
           'lifetime is ' + ttlMs() + 'ms by the database clock; a stall ' +
           'longer than ' + (ttlMs() - heartbeatMs()) + 'ms costs this node ' +
           'its membership and it exits.');
  log.debug("Leaving noteLateness(). Stalled.");
}

// The clause a fail-stop adds when a recent stall is the likely reason the row
// expired: within the last lifetime, and long enough to matter.
function stallClause() {
  log.debug("Entering stallClause().");
  if (!lastStall || monotonicMs() - lastStall.atMono > 2 * ttlMs() ||
      lastStall.ms < ttlMs() - heartbeatMs()) {
    log.debug("Leaving stallClause(). None.");
    return '';
  }
  log.debug("Leaving stallClause(). A stall.");
  return ' The likely cause is THIS NODE, not the store: its event loop was ' +
         'blocked for ' + lastStall.ms + 'ms, past its ' + ttlMs() + 'ms ' +
         'lifetime, so no heartbeat could run.';
}

/**
 * Renews this node's membership and leases once; exits the process when the
 * membership has lapsed or the service lease is lost in active-passive mode,
 * then contends for any role it does not hold.
 *
 * @returns a promise that settles when the beat and its contention are done
 */
function beat() {
  log.debug("Entering beat().");
  log.debug("Leaving beat().");
  return renew().then(function (member) {
    return member ? contendOnce() : null;
  });
}

/**
 * The renewal half of a beat: the heartbeat statement and what its answer
 * means. Settles when the heartbeat has; the contention is the caller's.
 *
 * @returns a promise of true when the node is still a member and should
 *   contend for the roles it does not hold
 */
function renew() {
  log.debug("Entering renew().");
  if (stopping || role !== 'front') {
    log.debug("Leaving renew(). Not beating.");
    return Promise.resolve(false);
  }
  const startedAt = monotonicMs();
  log.debug("Leaving renew().");
  return driver.heartbeat(nodeId, ttlMs(), nodeInfo()).then(function (answer) {
    if (!answer.alive) {
      failStop('STS-CLUSTER-0005', 'Its membership row had already expired ' +
               'when it was renewed, so another node may have taken over ' +
               'what it held. A node does not come back from that; it is ' +
               'restarted.' + stallClause());
      return false;
    }
    lastRenewOk = startedAt;
    heartbeatFailures = 0;
    lastHeartbeatError = '';
    const renewed = new Map(answer.leases.map(function (one) {
      return [one.name, one.token];
    }));
    Array.from(held.keys()).forEach(function (name) {
      if (renewed.get(name) === held.get(name)) {
        return;
      }
      held.delete(name);
      if (name === SERVICE_LEASE && mode() === 'active-passive') {
        failStop('STS-CLUSTER-0006', 'It lost the service lease, so another ' +
                 'node may be serving.');
        return;
      }
      const wanted = roles.get(name);
      log.warn('cluster: node ' + nodeId + ' lost the "' + name + '" lease.');
      if (wanted && typeof wanted.onLose === 'function') {
        try {
          wanted.onLose();
        } catch (e) {
          log.debug("Caught in renew(): " + ((e && e.message) || e));
        }
      }
    });
    refreshState();
    return !stopping;
  }, function (err) {
    heartbeatFailures += 1;
    lastHeartbeatError = err.message;
    const since = monotonicMs() - lastRenewOk;
    // The margin is one heartbeat: a renewal that has not landed by
    // `ttl - heartbeat` since the last one that did cannot be relied on to land
    // before the row expires by the database's clock.
    if (since >= ttlMs() - heartbeatMs()) {
      failStop('STS-CLUSTER-0004', 'It has not renewed its membership for ' +
               since + 'ms against a lifetime of ' + ttlMs() + 'ms (' +
               err.message + '). The other nodes may already treat it as ' +
               'dead and take over its leases.');
      return false;
    }
    log.warn(errorCodes.tag('STS-CLUSTER-0003') + 'cluster: a heartbeat ' +
             'failed (' + err.message + '); ' + since + 'ms since the last ' +
             'renewal, ' + (ttlMs() - since) + 'ms of lifetime left.');
    return false;
  });
}

// One contention at a time (#770's review). A beat whose contention is
// still asking — a takeover waiting, attempt by attempt, for the old
// holder's writes — starts none; the next beat after it settles does.
function contendOnce() {
  log.debug("Entering contendOnce().");
  if (contending) {
    log.debug("Leaving contendOnce(). Still contending.");
    return contending;
  }
  const epoch = heartbeatEpoch;
  const run = contend().then(function () {
    if (epoch === heartbeatEpoch && contending === run) {
      contending = null;
    }
  }, function (e) {
    log.debug("Caught in contendOnce(): " + ((e && e.message) || e));
    if (epoch === heartbeatEpoch && contending === run) {
      contending = null;
    }
  });
  contending = run;
  log.debug("Leaving contendOnce().");
  return run;
}

// Asks for every role some module wants led and this node does not hold —
// except one this node STOOD DOWN from a moment ago (`stepDown()`), which it
// does not ask for again until its hold-off has passed.
function contend() {
  log.debug("Entering contend().");
  let chain = Promise.resolve();
  const nowMono = monotonicMs();
  roles.forEach(function (handlers, name) {
    if (held.has(name)) {
      return;
    }
    if ((standingDownUntil.get(name) || 0) > nowMono) {
      return;
    }
    chain = chain.then(function () {
      return acquire(name).then(function (answer) {
        if (answer.held && typeof handlers.onGain === 'function') {
          try {
            handlers.onGain(answer.token);
          } catch (e) {
            log.debug("Caught in contend(): " + ((e && e.message) || e));
          }
        }
      });
    });
  });
  log.debug("Leaving contend().");
  return chain;
}

// ---------------------------------------------------------------------------
// LEASES.
// ---------------------------------------------------------------------------
/**
 * Asks for a lease. Unclustered, every lease is held (token 0).
 *
 * @param name - the lease's name
 * @returns a promise of `{ held, token }`, with `holder` or `error` when not
 *   held; it never rejects
 */
function acquire(name) {
  log.debug("Entering acquire(). name=" + name);
  if (!enabled()) {
    log.debug("Leaving acquire(). Not clustered.");
    return Promise.resolve({ held: true, token: 0, unclustered: true });
  }
  log.debug("Leaving acquire().");
  return driver.acquireLease(name, nodeId, ttlMs()).then(function (answer) {
    // A TAKEOVER STILL WAITING (#770's review). The driver bounds the ask,
    // so a takeover that has to wait for the previous holder's in-flight
    // writes answers "not yet" instead of holding the liveness connection
    // the heartbeat needs; it is asked again on the next beat. Said once
    // per wait, at info: it is the fence working, not a failure, and an
    // operator who sees it repeat for a lifetime is looking at a write
    // that does not finish.
    if (answer && answer.pending) {
      if (!pendingTakeovers.has(name)) {
        pendingTakeovers.add(name);
        log.info(errorCodes.tag('STS-CLUSTER-0165') + 'cluster: taking ' +
                 'over the "' + name + '" lease is waiting for writes the ' +
                 'previous holder (' + (answer.holder || 'unknown') + ') ' +
                 'still has in flight; asking again every ' + heartbeatMs() +
                 'ms.');
      }
    } else {
      pendingTakeovers.delete(name);
    }
    if (answer.held) {
      const was = held.get(name);
      held.set(name, answer.token);
      if (was !== answer.token) {
        log.info('cluster: node ' + nodeId + ' holds the "' + name +
                 '" lease at token ' + answer.token + '.');
      }
    }
    return answer;
  }, function (err) {
    log.warn(errorCodes.tag('STS-CLUSTER-0012') + 'cluster: asking for the "' +
             name + '" lease failed: ' + err.message);
    return { held: false, error: err.message };
  });
}

function waitForServiceLease() {
  log.debug("Entering waitForServiceLease().");
  let announced = false;
  log.debug("Leaving waitForServiceLease().");
  return new Promise(function (resolve) {
    function attempt() {
      log.debug("Entering attempt().");
      if (stopping) {
        log.debug("Leaving attempt(). Stopping.");
        return;
      }
      acquire(SERVICE_LEASE).then(function (answer) {
        if (answer.held) {
          log.info('cluster: node ' + nodeId + ' is the ACTIVE node ' +
                   '(service lease token ' + answer.token + '). Restoring ' +
                   'the store and binding.');
          resolve(answer);
          return;
        }
        if (!announced) {
          announced = true;
          log.info('cluster: node ' + nodeId + ' is a STANDBY. The service ' +
                   'lease is held by ' + (answer.holder || 'nobody reachable') +
                   '; nothing is restored and nothing binds until it is ' +
                   'released or expires. Asking again every ' + heartbeatMs() +
                   'ms.');
        }
        // NOT unref'd: a standby has nothing else keeping it alive, and a
        // standby that exited because it was idle would not be one.
        setTimeout(attempt, heartbeatMs());
      });
      log.debug("Leaving attempt().");
    }
    attempt();
  });
}

// A module that wants a role led by exactly one node. The role is contended
// for on every heartbeat; `onGain(token)` and `onLose()` say when this node
// starts and stops holding it.
/**
 * Registers a role to be led by exactly one node, contended for on every
 * heartbeat. Unclustered, `onGain(0)` is called at once.
 *
 * @param name - the role's lease name
 * @param handlers - `onGain(token)` and `onLose()`
 */
function lead(name, handlers) {
  log.debug("Entering lead(). name=" + name);
  roles.set(name, handlers || {});
  log.debug("Leaving lead().");
  if (!enabled()) {
    if (handlers && typeof handlers.onGain === 'function') {
      handlers.onGain(0);
    }
    return;
  }
  // Through the one-at-a-time door: a contention already asking is not
  // joined by a second, and this role is asked at the next beat.
  contendOnce();
}

/**
 * Says whether this node holds a lease; always true when unclustered.
 *
 * @param name - the lease's name
 * @returns true when held
 */
function holds(name) {
  log.debug("Entering holds().");
  log.debug("Leaving holds().");
  return !enabled() || held.has(name);
}

// ---------------------------------------------------------------------------
// STANDING DOWN FROM A ROLE (2026-09-22, #49): a planned handover, which is
// what `POST /admin-api/scheduler/step-down` asks of the scheduler's leader.
//
// The lease is EXPIRED in the store at the token this node holds it at (the
// driver's `releaseLease()`, which a lease that already changed hands does
// not touch), `onLose()` is called as a lost lease's is, and this node does
// not contend for the role again for `holdOffMs` — without that it would
// take the lease straight back on its next heartbeat, before any other node
// had asked. The hold-off defaults to three heartbeats: every other node
// contends once a heartbeat, so one of them has asked at least twice.
//
// Resolves `{ ok: true, token }` or `{ ok: false, reason }`, never rejects.
// A service that is not clustered has no other node to hand to, and says so.
// ---------------------------------------------------------------------------
const standingDownUntil = new Map();

/**
 * Hands a held role over: expires its lease at this node's token, calls
 * `onLose()`, and does not contend for it again for the hold-off.
 *
 * @param name - the lease's name
 * @param holdOffMs - how long not to ask again; three heartbeats by default
 * @returns a promise of `{ ok: true, token, released, holdOffMs }` or
 *   `{ ok: false, reason }`; it never rejects
 */
function stepDown(name, holdOffMs) {
  log.debug("Entering stepDown(). name=" + name);
  if (!enabled()) {
    log.debug("Leaving stepDown(). Not clustered.");
    return Promise.resolve({ ok: false, reason: 'not-clustered' });
  }
  if (!held.has(name)) {
    log.debug("Leaving stepDown(). Not held here.");
    return Promise.resolve({ ok: false, reason: 'not-held' });
  }
  const token = held.get(name);
  const hold = Math.max(heartbeatMs(),
                        Number(holdOffMs) > 0 ? Number(holdOffMs)
                          : 3 * heartbeatMs());
  standingDownUntil.set(name, monotonicMs() + hold);
  held.delete(name);
  const wanted = roles.get(name);
  if (wanted && typeof wanted.onLose === 'function') {
    try {
      wanted.onLose();
    } catch (e) {
      log.debug("Caught in stepDown(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving stepDown(). Releasing token " + token + ".");
  return driver.releaseLease(name, nodeId, token).then(function (released) {
    log.info('cluster: node ' + nodeId + ' stood down from the "' + name +
             '" lease (token ' + token + '); it will not ask for it again ' +
             'for ' + hold + 'ms.');
    return { ok: true, token: token, released: !!released, holdOffMs: hold };
  }, function (err) {
    log.warn(errorCodes.tag('STS-CLUSTER-0041') + 'cluster: standing down ' +
             'from the "' + name + '" lease failed (' + err.message + '); ' +
             'it expires on its own within ' + ttlMs() + 'ms, and this node ' +
             'does not renew it.');
    return { ok: false, reason: 'store', why: err.message };
  });
}

// Runs `fn` with `name` held, and every transaction it opens fenced by that
// lease's token. Resolves `{ held: false, holder }` without running it when
// another node holds the lease.
/**
 * Runs `fn` with a lease held, every transaction it opens fenced by the
 * lease's token.
 *
 * @param name - the lease's name
 * @param fn - the work to run
 * @returns a promise of `{ held: true, result }`, or `{ held: false, holder }`
 *   without running `fn` when another node holds the lease
 */
function withLease(name, fn) {
  log.debug("Entering withLease(). name=" + name);
  log.debug("Leaving withLease().");
  return acquire(name).then(function (answer) {
    if (!answer.held) {
      return { held: false, holder: answer.holder || '' };
    }
    const outer = leaseContext.getStore();
    const leases = ((outer && outer.leases) || []).concat(
      answer.unclustered ? [] : [{ name: name, token: answer.token }]);
    return leaseContext.run({ leases: leases }, function () {
      return Promise.resolve().then(fn).then(function (result) {
        return { held: true, result: result };
      });
    });
  });
}

// ---------------------------------------------------------------------------
// AGREEMENT: the fingerprint, once the key-encryption key is open.
// ---------------------------------------------------------------------------
/**
 * Compares this node's digest of AGREEMENT_SETTINGS with every live node's.
 *
 * @param keystore - the open keystore, whose key-encryption key keys the
 *   digest
 * @returns a promise of `{ agreed: true }`; it rejects when a live node's
 *   settings differ
 */
function agree(keystore) {
  log.debug("Entering agree().");
  if (!enabled() || role !== 'front') {
    log.debug("Leaving agree(). Nothing to agree.");
    return Promise.resolve({ agreed: true, skipped: true });
  }
  const values = {};
  AGREEMENT_SETTINGS.forEach(function (key) {
    try {
      values[key] = config.value(key);
    } catch (e) {
      log.debug("Caught in agree(): " + ((e && e.message) || e));
      values[key] = null;
    }
  });
  const canonical = JSON.stringify(values, Object.keys(values).sort());
  const keyed = keystore && typeof keystore.keyedDigest === 'function'
    ? keystore.keyedDigest('cluster-agreement', canonical) : null;
  fingerprint = keyed || ('unkeyed:' +
    stsCrypto.digest('sha256', canonical, 'base64url'));
  log.debug("Leaving agree().");
  return driver.agreeFingerprint(nodeId, fingerprint).then(function (answer) {
    if (answer.differing.length) {
      throw new Error(errorCodes.tag('STS-CLUSTER-0002') + 'cluster: this ' +
        'node\'s settings differ from ' + answer.differing.length + ' live ' +
        'node(s): ' + describeDiffering(answer.differing) + '. One of ' +
        AGREEMENT_SETTINGS.join(', ') + ' has a different value here, and ' +
        'two nodes with different values answer the same request two ways — ' +
        'a ticket sealed under one krbtgt key does not decrypt under the ' +
        'other. Nothing was written.');
    }
    log.info('cluster: node ' + nodeId + ' agrees with every live node on ' +
             AGREEMENT_SETTINGS.length + ' shared setting(s)' +
             (keyed ? '' : ' (UNKEYED digest: no key-encryption key is open)') +
             '.');
    return { agreed: true };
  });
}

// ---------------------------------------------------------------------------
// LEAVING, on SIGTERM/SIGINT. The leases expire now so a standby takes over in
// one heartbeat rather than a whole lifetime.
// ---------------------------------------------------------------------------
/**
 * Leaves the cluster on shutdown, releasing this node's leases so a standby
 * takes over within one heartbeat.
 *
 * @returns a promise that settles when done; a failure is logged
 */
function leave() {
  log.debug("Entering leave().");
  if (!enabled() || role !== 'front') {
    log.debug("Leaving leave(). Nothing to leave.");
    return Promise.resolve();
  }
  stopping = true;
  if (heartbeatTimer) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  stopCacheReport();
  log.debug("Leaving leave().");
  return driver.leaveCluster(nodeId).then(function () {
    log.info('cluster: node ' + nodeId + ' left; its leases were released.');
    held.clear();
  }, function (err) {
    log.warn(errorCodes.tag('STS-CLUSTER-0010') + 'cluster: leaving failed (' +
             err.message + '); this node\'s row and leases expire on their ' +
             'own within ' + ttlMs() + 'ms.');
  });
}

// ---------------------------------------------------------------------------
// WHAT THIS NODE SAYS ABOUT ITSELF, synchronously, and what the store says
// about every node, asynchronously. `/admin/cluster` and the API draw both.
// ---------------------------------------------------------------------------
/**
 * Reports what this node says about itself, synchronously: its mode, role,
 * heartbeat, leases and the capability verdict.
 *
 * @returns the status
 */
function status() {
  log.debug("Entering status().");
  const r = resolved || resolve();
  log.debug("Leaving status().");
  return {
    mode: r.mode, why: r.why || '', refused: r.refused || null,
    configured: String(config.value('cluster.mode')),
    nodeId: nodeId, name: nodeName(), role: role,
    joinedAt: joinedAt ? new Date(joinedAt).toISOString() : null,
    heartbeatMs: heartbeatMs(), ttlMs: ttlMs(),
    lastStallMs: lastStall ? lastStall.ms : 0,
    msSinceRenewal: lastRenewOk ? monotonicMs() - lastRenewOk : null,
    heartbeatFailures: heartbeatFailures,
    lastHeartbeatError: lastHeartbeatError || null,
    leases: Array.from(held.entries()).map(function (pair) {
      return { name: pair[0], token: pair[1] };
    }),
    fingerprintSet: !!fingerprint,
    agreementSettings: AGREEMENT_SETTINGS.slice(),
    capabilities: capabilities.report()
  };
}

/**
 * Reads every node's membership and leases from the store, with whether each
 * node's settings agree with this one's (the fingerprint itself is removed).
 *
 * @returns a promise of the state, `available: false` when not clustered
 */
function state() {
  log.debug("Entering state().");
  if (!driver || typeof driver.clusterState !== 'function' ||
      mode() === 'off') {
    log.debug("Leaving state(). No cluster.");
    return Promise.resolve({ available: false, self: status() });
  }
  log.debug("Leaving state().");
  return driver.clusterState().then(function (answer) {
    answer.available = true;
    answer.self = status();
    // THE FINGERPRINT ITSELF IS NOT HANDED OUT — only whether a node's agrees
    // with this one's. It is a keyed digest and reveals nothing, and a page
    // that printed it would still invite somebody to compare it by eye.
    // Unknown (null) in a request worker, which never computes one.
    answer.nodes = answer.nodes.map(function (node) {
      const copy = Object.assign({}, node);
      copy.agrees = !node.fingerprint || !fingerprint ? null
        : node.fingerprint === fingerprint;
      delete copy.fingerprint;
      return copy;
    });
    // The rows folded by name, beside the whole list (foldMembers()).
    answer.members = foldMembers(answer.nodes, answer.now);
    return answer;
  });
}

// THE MEMBERS FOLDED BY NAME (2026-09-30). A node restarted under the same
// name joins under a fresh node id, so every restart leaves a dead membership
// row until the 24-hour sweep — and the Cluster page drew each as one more
// node "that left or expired": testidpna showed 24 beside three healthy
// members. The name is what an operator means by a node (the persistence
// origin and the Worker Pools and Node Health pages already key by it), so a
// dead row whose name has a LIVE row is that node's RESTART HISTORY, counted
// on the live row, and only a name with no live row at all has left or
// expired — drawn once, as its latest row, with its earlier lives counted.
// The rows themselves are untouched: this is a reading of them, and the API
// carries the whole list beside it.
/**
 * Folds membership rows by node name.
 *
 * @param nodes - the member rows, as `state()` answers them
 * @param now - the database clock, in milliseconds
 * @returns `{ live, restarts, gone }`: the live rows; for each live name, how
 *   many earlier rows it has and when the latest of them ended; and one row
 *   per name with no live row (its latest), with `earlierLives`
 */
function foldMembers(nodes, now) {
  log.debug("Entering foldMembers().");
  const isLive = function (node) {
    return !node.leftAt && node.expiresAt > now;
  };
  const endOf = function (node) {
    return node.leftAt || node.expiresAt || 0;
  };
  const live = (nodes || []).filter(isLive);
  const liveNames = new Set(live.map(function (node) {
    return node.name || '';
  }));
  const restarts = {};
  const goneByName = new Map();
  (nodes || []).forEach(function (node) {
    if (isLive(node)) {
      return;
    }
    const name = node.name || '';
    // A row with no name cannot be anybody's earlier life: it stands alone.
    if (name && liveNames.has(name)) {
      const r = restarts[name] || { count: 0, lastEndedAt: 0 };
      r.count += 1;
      r.lastEndedAt = Math.max(r.lastEndedAt, endOf(node));
      restarts[name] = r;
      return;
    }
    const key = name || ('id:' + node.nodeId);
    const held = goneByName.get(key);
    if (!held) {
      goneByName.set(key, Object.assign({}, node, { earlierLives: 0 }));
    } else if (endOf(node) > endOf(held)) {
      goneByName.set(key, Object.assign({}, node,
                                        { earlierLives: held.earlierLives + 1 }));
    } else {
      held.earlierLives += 1;
    }
  });
  const gone = Array.from(goneByName.values()).sort(function (a, b) {
    return endOf(b) - endOf(a);
  });
  log.debug("Leaving foldMembers().");
  return { live: live, restarts: restarts, gone: gone };
}

// THE LAST STATE READ, for a console page that is drawn synchronously. Read on
// every heartbeat by a front process, and on demand — no more than once a
// heartbeat — by whichever process draws the page, so a request worker serving
// /admin/cluster is at most one heartbeat behind rather than empty.
let lastState = null;
let lastStateAt = 0;
let refreshing = null;

/**
 * Rereads the cluster state for snapshot(); concurrent calls share one read.
 *
 * @returns a promise of the new state, or the last one on failure
 */
function refreshState() {
  log.debug("Entering refreshState().");
  if (refreshing) {
    log.debug("Leaving refreshState(). One is running.");
    return refreshing;
  }
  refreshing = state().then(function (answer) {
    lastState = answer;
    lastStateAt = Date.now();
    refreshing = null;
    return answer;
  }, function (err) {
    refreshing = null;
    log.debug("Caught in refreshState(): " + ((err && err.message) || err));
    return lastState;
  });
  log.debug("Leaving refreshState().");
  return refreshing;
}

/**
 * Returns the last cluster state read, for a page drawn synchronously, and
 * starts a reread when it is older than a heartbeat.
 *
 * @returns `state` and its `ageMs`
 */
function snapshot() {
  log.debug("Entering snapshot().");
  if (enabled() && Date.now() - lastStateAt > heartbeatMs()) {
    refreshState();
  }
  log.debug("Leaving snapshot().");
  return { state: lastState,
           ageMs: lastStateAt ? Date.now() - lastStateAt : null };
}

// The environment a request worker is forked with. See the header.
/**
 * Returns the environment a request worker is forked with: the node id, the
 * mode and the service lease's token.
 *
 * @returns the environment variables
 */
function forkEnvironment() {
  log.debug("Entering forkEnvironment().");
  const env = startEnvironment();
  if (nodeId) {
    env[ENV_NODE] = nodeId;
    env[ENV_MODE] = mode();
  }
  if (held.has(SERVICE_LEASE)) {
    env[ENV_SERVICE_TOKEN] = String(held.get(SERVICE_LEASE));
  }
  log.debug("Leaving forkEnvironment().");
  return env;
}

/**
 * Returns this node's id, '' when not clustered. Exported as `nodeId`.
 *
 * @returns the node id
 */
function currentNodeId() {
  log.debug("Entering currentNodeId().");
  log.debug("Leaving currentNodeId().");
  return nodeId;
}

// ---------------------------------------------------------------------------
// THE MEMBERSHIP THIS PROCESS IS PART OF, BEFORE IT JOINS (#617). The store
// adopts this process's origin before `gate()` joins, and the origin claim
// records the membership that took it so a successor can take over a claim
// whose membership has gone (`persistence_postgres.js`, `adoptOrigin()`). So
// a front process's id is chosen here, on first asking, and `gate()` joins
// under the same one; a worker answers the id its front joined under, which
// it inherited. Still random per start: a membership that lapsed must never
// come back as itself.
// ---------------------------------------------------------------------------
/**
 * Returns the node id this process's membership has or will have: the joined
 * id, a worker's inherited one, or one chosen now that `gate()` will use.
 *
 * @returns the node id
 */
function plannedNodeId() {
  log.debug("Entering plannedNodeId().");
  if (nodeId) {
    log.debug("Leaving plannedNodeId(). Joined.");
    return nodeId;
  }
  if (process.env.STS_REQUEST_WORKER && process.env[ENV_NODE]) {
    log.debug("Leaving plannedNodeId(). Inherited.");
    return String(process.env[ENV_NODE]);
  }
  if (!plannedId) {
    plannedId = stsCrypto.randomUuid();
  }
  log.debug("Leaving plannedNodeId(). Planned.");
  return plannedId;
}

/**
 * Returns this start of the node: a front process's own, random per start,
 * or the one a request worker inherited from its front.
 *
 * @returns the start id
 */
function startId() {
  log.debug("Entering startId().");
  if (!ownStartId) {
    ownStartId = process.env.STS_REQUEST_WORKER && process.env[ENV_START]
      ? String(process.env[ENV_START]) : stsCrypto.randomUuid();
  }
  log.debug("Leaving startId().");
  return ownStartId;
}

/**
 * The part of a request worker's environment that hands on this start
 * (`common/request_pool.js`'s `threadEnvironment()`).
 *
 * @returns `{ STS_CLUSTER_INTERNAL_START_ID }`
 */
function startEnvironment() {
  log.debug("Entering startEnvironment().");
  const env = {};
  env[ENV_START] = startId();
  log.debug("Leaving startEnvironment().");
  return env;
}

/**
 * This worker thread's own run (#2825): the id the pool handed it, or ''
 * in a front process, which is its start.
 *
 * @returns the run id, or ''
 */
function threadRun() {
  log.debug("Entering threadRun().");
  const out = process.env.STS_REQUEST_WORKER
    ? String(process.env[ENV_THREAD_RUN] || '') : '';
  log.debug("Leaving threadRun().");
  return out;
}

/**
 * The part of a request worker's environment that names its own run
 * (`common/request_pool.js`'s `threadEnvironment()`, #2825).
 *
 * @param run - the run id the pool drew for the thread
 * @returns `{ STS_CLUSTER_INTERNAL_THREAD_RUN }`
 */
function threadRunEnvironment(run) {
  log.debug("Entering threadRunEnvironment().");
  const env = {};
  env[ENV_THREAD_RUN] = String(run || '');
  log.debug("Leaving threadRunEnvironment().");
  return env;
}

/**
 * Whether the node that recorded `runner` (`{ node, start }`) is still the
 * one running: the same start as this process's, or, clustered, a member
 * that has neither left nor lapsed.
 *
 * @param runner - `{ node, start }`
 * @returns true when alive, false when gone, null when not known
 */
function runnerAlive(runner) {
  log.debug("Entering runnerAlive().");
  if (!runner || !runner.start) {
    log.debug("Leaving runnerAlive(). Not known.");
    return null;
  }
  if (runner.start === startId()) {
    log.debug("Leaving runnerAlive(). This start.");
    return true;
  }
  if (!enabled() || !runner.node) {
    log.debug("Leaving runnerAlive(). Another start, no cluster.");
    return false;
  }
  const last = snapshot().state;
  if (!last || !Array.isArray(last.nodes)) {
    log.debug("Leaving runnerAlive(). No membership read yet.");
    return null;
  }
  const now = Number(last.now) || Date.now();
  const alive = last.nodes.some(function (node) {
    return node && node.nodeId === runner.node && !node.leftAt &&
      Number(node.expiresAt) > now;
  });
  log.debug("Leaving runnerAlive(). " + alive);
  return alive;
}

// For tests.
/**
 * Resets every piece of state. For tests.
 *
 * @param options - optional; `exit` replaces the function that exits the
 *   process
 */
function reset(options) {
  log.debug("Entering reset().");
  if (heartbeatTimer) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  stopCacheReport();
  cacheReport = null;
  driver = null;
  resolved = null;
  nodeId = '';
  plannedId = '';
  ownStartId = '';
  role = 'none';
  joinedAt = 0;
  lastRenewOk = 0;
  heartbeatFailures = 0;
  lastHeartbeatError = '';
  heartbeatInFlight = false;
  contending = null;
  pendingTakeovers.clear();
  heartbeatEpoch += 1;
  stopping = false;
  fingerprint = '';
  lastState = null;
  lastStateAt = 0;
  refreshing = null;
  held.clear();
  roles.clear();
  standingDownUntil.clear();
  [ENV_NODE, ENV_MODE, ENV_SERVICE_TOKEN].forEach(function (name) {
    delete process.env[name];
  });
  if (options && typeof options.exit === 'function') {
    exitProcess = options.exit;
  }
  log.debug("Leaving reset().");
}

// DECLARED AT REQUIRE TIME, like every capability: `gate()` holds active-active
// to the table before anything later in startup runs, so a capability can only
// be the CODE being present — a runtime failure of either is fatal on its own
// (a node that cannot join or agree does not start).
capabilities.provide('cluster.membership');
capabilities.provide('cluster.settings-agreement');

/**
 * Several containers against one store (#46): a node's membership, the leases
 * it holds, and the fence every write it makes is held to.
 *
 * `persistence.js` calls gate() when the store opens, before anything is
 * restored; a node that loses its right to write exits.
 * @namespace
 */
module.exports = {
  SERVICE_LEASE: SERVICE_LEASE,
  AGREEMENT_SETTINGS: AGREEMENT_SETTINGS,
  resolve: resolve,
  mode: mode,
  enabled: enabled,
  plannedNodeId: plannedNodeId,
  isActiveActive: isActiveActive,
  gate: gate,
  agree: agree,
  beat: beat,
  acquire: acquire,
  lead: lead,
  holds: holds,
  stepDown: stepDown,
  withLease: withLease,
  leave: leave,
  status: status,
  state: state,
  refreshState: refreshState,
  snapshot: snapshot,
  foldMembers: foldMembers,
  // The main port's leaves, on this node's row and read off every live one's
  // (#248, the SAML metadata's back-channel key).
  setListenerCertificates: setListenerCertificates,
  listenerCertificatesOfLiveNodes: listenerCertificatesOfLiveNodes,
  forkEnvironment: forkEnvironment,
  nodeId: currentNodeId,
  startId: startId,
  startEnvironment: startEnvironment,
  threadRun: threadRun,
  threadRunEnvironment: threadRunEnvironment,
  runnerAlive: runnerAlive,
  // The node's stable name (`cluster.nodeName`, or the host name), which a
  // restarted process's persistence origin is derived from (2026-09-18).
  nodeName: nodeName,
  reset: reset
};
