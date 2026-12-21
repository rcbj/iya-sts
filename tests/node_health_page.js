// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: node_health_page.js
//
// ===========================================================================
// MONITORING → NODE HEALTH (#329): THE ARITHMETIC, THE SOURCES THAT ARE NOT
// THERE, AND EVERY PROCESS COUNTED.
//
// `admin-ui/node_health_admin.ts` reads a cgroup, `/proc`, every worker over
// the channel and the ECS task metadata endpoint. Its constructor takes each
// of those as a dependency, so this file hands it a cgroup of its own — a
// temporary directory of cgroup v2 files it rewrites between samples — a
// clock it moves, and pools that answer what it says. Eight claims,
// numbered as they were: the eighth, a real post-quantum child answering its
// memory, went with that pool in #363 — post-quantum signing and scrypt run
// on libuv's thread pool now, inside each process, and have no children.
//
//   1. CPU UTILISATION is CPU time over wall time against `cpu.max`'s
//      quota: two samples taken for a first page, the kept sample used by a
//      page a second later, and a fresh pair again for a sample over a minute
//      old or a counter that went backwards; throttling as a share of the
//      periods.
//   2. NO QUOTA, NO LIMIT: `cpu.max` of `max` is a share of
//      `os.availableParallelism()` and says so; `memory.max` of `max` gives
//      no percentage and says so.
//   3. A SOURCE THAT IS NOT THERE IS A SENTENCE — no cgroup, a v1 host
//      without a cpuacct controller,
//      not Linux, no ECS endpoint, an ECS endpoint that does not answer —
//      and never a zero.
//   4. THE PROCESS'S OWN CGROUP is found through `/proc/self/cgroup` when the
//      root is a host's.
//   5. EVERY PROCESS AND WORKER THREAD IS COUNTED: the front process with
//      the process's resident size and CPU time, each worker THREAD that
//      answered with its own heap and neither of those (#364: they are the
//      process's in a thread), a worker that did not answer listed as such
//      with nothing read from `/proc`, the debugger's api child — from its
//      own answer, or from `/proc` when it gave none — and totals that add
//      the resident size of processes only; and no post-quantum child.
//   6. THE ECS FIGURES are the container's own stats in `/task/stats`,
//      against `/task`'s limits.
//   7. THE REAL CHANNEL carries a worker thread's `process.memoryUsage()`
//      back (`request_pool.askWorkerPoolStatus()` over a stub worker thread,
//      keyed by its threadId), the REAL `request_worker.ts` sends it, and the
//      page is drawn, pinned to the front process and refused to a realm's
//      own administrator.
//   9. CGROUP V1 (Fargate's): cpuacct.usage against cfs_quota_us /
//      cfs_period_us, usage_in_bytes against limit_in_bytes and the rest,
//      found through controller-named hierarchies; v1's "no limit" sentinel
//      and a quota of -1 falling back to the ECS TASK's limits, said; no
//      cgroup at all on ECS drawn from the agent's figures, labelled; and
//      the cluster totals adding whichever each node reported.
//  10. THE GARBAGE COLLECTION (#611): `collectGarbage()` asks the ready
//      worker threads named — every one for `all`, none for `front` — and
//      collects the front's own, a thread that does not answer listed as
//      unanswered under STS-CORE-0159, a front that cannot collect a 500
//      under STS-CORE-0158, an unknown action, a malformed target and a
//      thread this node does not have refused under STS-CORE-0160 with
//      nothing collected, one audit row per press; the page draws the
//      buttons for a reader who may write and the answer in place
//      (`WebAnswers.redraw()`). Section 7 holds the real channel: the stub
//      worker thread collects its own isolate with `common/heap_collector.ts`
//      and the real `request_worker.ts` answers the same way.
//
// Section 5 also holds the child's rows: the debugger's api child with its
// own five figures when it answered, and a /proc row saying why when it did
// not. `tests/debugger_api_process.js` holds the preload that makes the
// debugger's api child answer.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const requestPool = require('../common/request_pool');
const app = require('../common/app');
const HttpStatus = require('../common/http_status');
// Loading a module registers nothing since #50's R1, so the page's route is
// registered here. The console shell comes first, as in the composition root.
require('../admin-ui/admin').registerRoutes(app);
const nodeHealthAdmin = require('../admin-ui/node_health_admin');
nodeHealthAdmin.registerRoutes(app);
const adminScope = require('../admin-ui/admin_scope');

const NodeHealthAdmin = nodeHealthAdmin.NodeHealthAdmin;
const PROTO = requestPool.PROTOCOL_POOL;
const MIB = 1024 * 1024;

const log = require('bunyan').createLogger({
  name: 'node_health_page',
  level: process.env.LOG_LEVEL || 'info' });

// The stub request worker, a THREAD as the real one is since #364: `begin`
// in, `ready` out over `parentPort`; `{ poolStatus }` answered with its
// memory and its threadId, as `request_worker.ts` answers it.
// `{ collectGarbage }` (#611) is answered with a real collection of its
// own isolate, by the module the real worker answers it with.
const COLLECTOR = path.join(__dirname, '..', 'common', 'heap_collector');
const STUB = [
  "'use strict';",
  "const http = require('http');",
  "const wt = require('worker_threads');",
  "wt.parentPort.on('message', function (m) {",
  "  if (m && m.poolStatus) {",
  "    wt.parentPort.postMessage({ poolStatus: true, id: m.id,",
  "      pid: wt.threadId, memory: process.memoryUsage(),",
  "      cpu: process.cpuUsage(), uptimeS: 1 });",
  "    return;",
  "  }",
  "  if (m && m.collectGarbage) {",
  "    const collector = require(" + JSON.stringify(COLLECTOR) + ");",
  "    wt.parentPort.postMessage({ collectGarbage: true, id: m.id,",
  "      pid: wt.threadId,",
  "      collection: collector.collect({ debug: function () {} }) });",
  "    return;",
  "  }",
  "  if (m && m.stop) { process.exit(0); }",
  "  if (!m || !m.begin) { return; }",
  "  const server = http.createServer(function (req, res) { res.end(''); });",
  "  server.listen(m.socket, function () {",
  "    wt.parentPort.postMessage({ ready: true });",
  "  });",
  "});",
  ""
].join('\n');

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

async function waitFor(test, ms) {
  log.debug("Entering waitFor().");
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if (test()) {
      log.debug("Leaving waitFor(). Met.");
      return true;
    }
    await sleep(50);
  }
  log.debug("Leaving waitFor(). Timed out.");
  return !!test();
}

// Every temporary directory made, removed when the file ends.
const tempDirs = [];

// A temporary directory holding `files` ({ relative path: text }).
function tree(files) {
  log.debug("Entering tree().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-node-health-'));
  tempDirs.push(dir);
  Object.keys(files).forEach(function (name) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, files[name]);
  });
  log.debug("Leaving tree().");
  return dir;
}

function cpuStat(usageUsec) {
  log.debug("Entering cpuStat().");
  log.debug("Leaving cpuStat().");
  return 'usage_usec ' + usageUsec + '\nuser_usec ' + (usageUsec * 0.75) +
    '\nsystem_usec ' + (usageUsec * 0.25) + '\nnr_periods 200\n' +
    'nr_throttled 10\nthrottled_usec 3000000\n';
}

// A cgroup v2 directory of a container with two vCPUs and 1 GiB.
function aCgroup(overrides) {
  log.debug("Entering aCgroup().");
  const files = Object.assign({
    'cgroup.controllers': 'cpuset cpu io memory pids\n',
    'cpu.stat': cpuStat(10000000),
    'cpu.max': '200000 100000\n',
    'memory.current': String(512 * MIB) + '\n',
    'memory.max': String(1024 * MIB) + '\n',
    'memory.peak': String(600 * MIB) + '\n',
    'memory.stat': 'anon ' + (300 * MIB) + '\nfile ' + (200 * MIB) +
                   '\nkernel ' + (12 * MIB) + '\nsock 0\n',
    'memory.events': 'low 0\nhigh 0\nmax 0\noom 0\noom_kill 2\n'
  }, overrides || {});
  Object.keys(files).forEach(function (name) {
    if (files[name] === null) {
      delete files[name];
    }
  });
  log.debug("Leaving aCgroup().");
  return tree(files);
}

// A pool that answers nothing, and no debugger child.
function quietPools() {
  log.debug("Entering quietPools().");
  log.debug("Leaving quietPools().");
  return {
    requestPool: function () {
      return { stats: function () {
        return { workers: [] };
      }, askWorkerPoolStatus: function () {
        return Promise.resolve({});
      } };
    },
    debuggerProcess: function () {
      return { status: function () {
        return { pid: null };
      } };
    }
  };
}

// An instance over `cgroupRoot`, a clock this file moves (and `onSleep` run
// while it "sleeps"), and whatever else `extra` replaces.
function anInstance(cgroupRoot, extra) {
  log.debug("Entering anInstance().");
  const clock = { us: 1000000000 };
  const deps = Object.assign(NodeHealthAdmin.defaultDeps(), quietPools(), {
    cgroupRoot: cgroupRoot,
    procRoot: tree({ 'self/cgroup': '0::/\n' }),
    platform: 'linux',
    ecsUri: function () {
      return '';
    },
    clockUs: function () {
      return clock.us;
    },
    sleep: function (ms) {
      clock.us += ms * 1000;
      if (clock.onSleep) {
        clock.onSleep();
      }
      return Promise.resolve();
    },
    availableParallelism: function () {
      return 4;
    }
  }, extra || {});
  const instance = new NodeHealthAdmin(deps);
  log.debug("Leaving anInstance().");
  return { instance: instance, clock: clock };
}

// ---------------------------------------------------------------------------
// 1. CPU UTILISATION, AND THE MEMORY FIGURES.
// ---------------------------------------------------------------------------
async function checkTheArithmetic(t) {
  log.debug("Entering checkTheArithmetic().");
  t.log.info('=== 1. CPU time over wall time against the quota; memory ' +
             'against the limit ===');
  const dir = aCgroup();
  const made = anInstance(dir);
  const clock = made.clock;
  // The first page: two samples 500 ms apart, between which the container
  // used 500 ms of CPU — one CPU of two.
  clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(10500000));
  };
  let view = await made.instance.nodeHealthView();
  let cpu = view.cpu;
  t.equal(cpu.available, true, 'the CPU is read');
  t.equal(cpu.sampled, 'fresh-sample', 'the first page samples twice');
  t.equal(cpu.windowSeconds, 0.5, 'half a second apart');
  t.equal(cpu.limitVcpus, 2, 'cpu.max 200000/100000 is two vCPUs');
  t.equal(cpu.coresUsed, 1, 'one CPU was used');
  t.equal(cpu.utilisationPercent, 50, 'which is 50 % of the quota');
  t.equal(cpu.usageSeconds, 10.5, 'the cumulative CPU time in seconds');
  t.check(!!cpu.throttling && cpu.throttling.throttledPercentOfPeriods === 5 &&
          cpu.throttling.throttledSeconds === 3,
          'throttling is 10 of 200 periods, 3 s', JSON.stringify(cpu));
  // A second page a second later: the kept sample is used, and 1.5 s of CPU
  // in that second is 75 %.
  clock.onSleep = null;
  clock.us += 1000000;
  fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(12000000));
  view = await made.instance.nodeHealthView();
  cpu = view.cpu;
  t.equal(cpu.sampled, 'since-previous-sample',
          'a page a second later uses the kept sample');
  t.equal(cpu.windowSeconds, 1, 'over the second since');
  t.equal(cpu.utilisationPercent, 75, '1.5 CPUs of two is 75 %');
  // Over a minute later: a fresh pair, not an average over the minute.
  clock.us += 120 * 1000000;
  clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(12100000));
  };
  view = await made.instance.nodeHealthView();
  t.check(view.cpu.sampled === 'fresh-sample' &&
          view.cpu.utilisationPercent === 10,
          'a sample over a minute old is not used; a fresh pair is (0.1 s ' +
          'in 0.5 s of two vCPUs is 10 %)', JSON.stringify(view.cpu));
  // A counter that went backwards (a new cgroup): a fresh pair again.
  clock.us += 1000000;
  fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(100));
  clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(250100));
  };
  view = await made.instance.nodeHealthView();
  t.check(view.cpu.sampled === 'fresh-sample' &&
          view.cpu.utilisationPercent === 25,
          'a counter that went backwards is sampled afresh, not drawn as a ' +
          'negative', JSON.stringify(view.cpu));
  const mem = view.memory;
  t.equal(mem.available, true, 'the memory is read');
  t.equal(mem.currentBytes, 512 * MIB, 'memory.current');
  t.equal(mem.limitBytes, 1024 * MIB, 'memory.max');
  t.equal(mem.utilisationPercent, 50, '512 MiB of 1 GiB is 50 %');
  t.check(mem.anonBytes === 300 * MIB && mem.fileBytes === 200 * MIB &&
          mem.kernelBytes === 12 * MIB && mem.peakBytes === 600 * MIB &&
          mem.oomKills === 2,
          'anon, file, kernel, peak and oom_kill from their files',
          JSON.stringify(mem));
  t.check(view.cgroup === dir, 'the cgroup root is the container\'s when ' +
          '/proc/self/cgroup says 0::/', view.cgroup);
  log.debug("Leaving checkTheArithmetic().");
}

// ---------------------------------------------------------------------------
// 2. NO QUOTA AND NO LIMIT.
// ---------------------------------------------------------------------------
async function checkNoLimits(t) {
  log.debug("Entering checkNoLimits().");
  t.log.info('=== 2. no quota and no limit are said, not guessed ===');
  const dir = aCgroup({ 'cpu.max': 'max 100000\n', 'memory.max': 'max\n' });
  const made = anInstance(dir);
  made.clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu.stat'), cpuStat(11000000));
  };
  const view = await made.instance.nodeHealthView();
  t.check(view.cpu.limitVcpus === null &&
          view.cpu.limitSource === 'unlimited' &&
          view.cpu.percentOfVcpus === 4 &&
          view.cpu.utilisationPercent === 50 &&
          /os\.availableParallelism\(\)/.test(view.cpu.limitText),
          'cpu.max "max": the share is of the 4 CPUs node reports, and it ' +
          'says so (2 CPUs of 4 is 50 %)', JSON.stringify(view.cpu));
  t.check(view.memory.limitBytes === null &&
          view.memory.utilisationPercent === null &&
          /No memory limit/.test(view.memory.limitText),
          'memory.max "max": no percentage, and a sentence',
          JSON.stringify(view.memory));
  const bare = aCgroup({ 'cpu.max': null, 'memory.max': null });
  const again = anInstance(bare);
  const noFiles = await again.instance.nodeHealthView();
  t.check(noFiles.cpu.limitSource === 'no-cpu.max' &&
          /no cpu\.max/.test(noFiles.cpu.limitText) &&
          /no memory\.max/.test(noFiles.memory.limitText),
          'a cgroup with no cpu.max or memory.max says it has none',
          noFiles.cpu.limitText + ' / ' + noFiles.memory.limitText);
  log.debug("Leaving checkNoLimits().");
}

// ---------------------------------------------------------------------------
// 3. SOURCES THAT ARE NOT THERE.
// ---------------------------------------------------------------------------
async function checkUnavailable(t) {
  log.debug("Entering checkUnavailable().");
  t.log.info('=== 3. a source that is not there is a sentence, never a ' +
             'zero ===');
  const empty = tree({ 'nothing': '' });
  let view = await anInstance(empty).instance.nodeHealthView();
  t.check(view.cpu.available === false && view.memory.available === false &&
          /no cgroup v2/.test(view.cpu.unavailableText) &&
          !('utilisationPercent' in view.cpu) &&
          !('currentBytes' in view.memory),
          'no cgroup v2: both unavailable, with a sentence and no figure',
          JSON.stringify([view.cpu, view.memory]));
  // A cgroup v1 host with a memory controller and no cpuacct: its memory
  // is read (section 9 has the rest), and the CPU says what is missing.
  const v1 = tree({ 'memory/memory.usage_in_bytes': '1000\n' });
  view = await anInstance(v1).instance.nodeHealthView();
  t.check(view.memory.available === true && view.memory.cgroupVersion === 1 &&
          view.cpu.available === false &&
          /cpuacct/.test(view.cpu.unavailableText),
          'a cgroup v1 host is read as one, and a missing controller is said',
          JSON.stringify([view.memory.cgroupVersion,
                          view.cpu.unavailableText]));
  view = await anInstance(aCgroup(), { platform: 'darwin' }).instance
    .nodeHealthView();
  t.check(view.cpu.available === false && /not running on Linux/.test(
    view.cpu.unavailableText), 'not Linux says so', view.cpu.unavailableText);
  const noCurrent = aCgroup({ 'memory.current': null });
  view = await anInstance(noCurrent).instance.nodeHealthView();
  t.check(view.memory.available === false &&
          /memory\.current/.test(view.memory.unavailableText),
          'a cgroup without memory.current says which file is missing',
          view.memory.unavailableText);
  t.check(view.ecs.available === false &&
          /ECS_CONTAINER_METADATA_URI_V4 is not set/.test(
            view.ecs.unavailableText),
          'no ECS endpoint is said in words', view.ecs.unavailableText);
  view = await anInstance(aCgroup(), {
    ecsUri: function () {
      return 'http://169.254.170.2/v4/abc';
    },
    fetchJson: function () {
      return Promise.reject(new Error('The operation was aborted due to ' +
                                      'timeout'));
    } }).instance.nodeHealthView();
  t.check(view.ecs.available === false &&
          view.ecs.errorCode === undefined &&
          /did not answer/.test(view.ecs.unavailableText),
          'an ECS endpoint that does not answer is said, and its code ' +
          '(STS-CORE-0125, logged) is not in the answer',
          JSON.stringify(view.ecs));
  // #2481: the agent's own address and nothing else link-local.
  let fetched = 0;
  view = await anInstance(aCgroup(), {
    ecsUri: function () {
      return 'http://169.254.169.254/latest';
    },
    fetchJson: function () {
      fetched += 1;
      return Promise.resolve({});
    } }).instance.nodeHealthView();
  t.check(view.ecs.available === false && fetched === 0 &&
          /did not answer/.test(view.ecs.unavailableText),
          'an ECS variable naming another metadata address is not read ' +
          '(STS-CORE-0189, logged), and is said as no answer',
          JSON.stringify({ fetched: fetched, ecs: view.ecs }));
  t.check(view.machine && /NOT the container/.test(view.machine.text),
          'the machine\'s own figures are labelled as not the container\'s',
          view.machine && view.machine.text);
  log.debug("Leaving checkUnavailable().");
}

// ---------------------------------------------------------------------------
// 4. THE PROCESS'S OWN CGROUP ON A HOST.
// ---------------------------------------------------------------------------
async function checkOwnCgroup(t) {
  log.debug("Entering checkOwnCgroup().");
  t.log.info('=== 4. the process\'s own cgroup, found through ' +
             '/proc/self/cgroup ===');
  const root = tree({
    'cgroup.controllers': 'cpu memory\n',
    'system.slice/sts.scope/cpu.stat': cpuStat(1000),
    'system.slice/sts.scope/cpu.max': '100000 100000\n',
    'system.slice/sts.scope/memory.current': String(64 * MIB) + '\n',
    'system.slice/sts.scope/memory.max': String(256 * MIB) + '\n'
  });
  const made = anInstance(root, {
    procRoot: tree({ 'self/cgroup': '0::/system.slice/sts.scope\n' }) });
  const view = await made.instance.nodeHealthView();
  t.check(view.cgroup === path.join(root, 'system.slice/sts.scope') &&
          view.memory.utilisationPercent === 25 &&
          view.cpu.limitVcpus === 1,
          'the directory /proc/self/cgroup names is read, not the host\'s ' +
          'root', JSON.stringify({ cgroup: view.cgroup,
                                   memory: view.memory.utilisationPercent }));
  log.debug("Leaving checkOwnCgroup().");
}

// ---------------------------------------------------------------------------
// 5. EVERY PROCESS OF THE NODE.
// ---------------------------------------------------------------------------
function memoryOf(rss, heap) {
  log.debug("Entering memoryOf().");
  log.debug("Leaving memoryOf().");
  return { rss: rss, heapUsed: heap, heapTotal: heap * 2, external: 1024,
           arrayBuffers: 512 };
}

async function checkEveryProcess(t) {
  log.debug("Entering checkEveryProcess().");
  t.log.info('=== 5. the front process, every worker thread, the ' +
             'debugger\'s child, and the totals ===');
  const status = function (kb) {
    return 'Name:\tnode\nVmHWM:\t' + (kb * 2) + ' kB\nVmRSS:\t' + kb +
      ' kB\n';
  };
  const proc = tree({ 'self/cgroup': '0::/\n',
                      '9002/status': status(20 * 1024) });
  const asked = {};
  // The debugger's api child answers only while `debuggerAnswers` is set.
  let debuggerAnswers = true;
  // The pool's workers are THREADS of pid 4242 (#364), and the pool's `pid`
  // for each is its threadId: 3 to 6 here. Each answers with what a thread's
  // process.memoryUsage() gives — a resident size that is the PROCESS's (the
  // page must not add it again) and a heap that is its own.
  const made = anInstance(aCgroup(), {
    procRoot: proc,
    pid: 4242,
    memoryUsage: function () {
      return memoryOf(100 * MIB, 40 * MIB);
    },
    cpuUsage: function () {
      return { user: 2000000, system: 500000 };
    },
    requestPool: function () {
      return {
        stats: function () {
          return { workers: [
            { pid: 3, pool: 'protocol', ready: true },
            { pid: 4, pool: 'protocol', ready: true },
            { pid: 5, pool: 'surfaces', ready: true },
            { pid: 6, pool: 'protocol', ready: false }] };
        },
        askWorkerPoolStatus: function (ms) {
          asked.workers = ms;
          asked.arguments = arguments.length;
          return Promise.resolve({
            3: { memory: memoryOf(100 * MIB, 30 * MIB),
                 cpu: { user: 2000000, system: 500000 }, uptimeS: 60 },
            5: { memory: memoryOf(100 * MIB, 20 * MIB),
                 cpu: null, uptimeS: 60 }
          });
        }
      };
    },
    debuggerProcess: function () {
      return {
        status: function () {
          return { pid: 9002 };
        },
        askMemory: function (ms) {
          asked.debugger = ms;
          return Promise.resolve(debuggerAnswers
            ? { pid: 9002, memory: memoryOf(50 * MIB, 25 * MIB),
                cpu: { user: 0, system: 0 }, uptimeS: 90 }
            : null);
        }
      };
    }
  });
  let view = await made.instance.nodeHealthView();
  let p = view.processes;
  const byPid = function (pid) {
    return p.rows.filter(function (r) {
      return r.pid === pid && r.kind === 'process';
    })[0];
  };
  const byThread = function (threadId) {
    return p.rows.filter(function (r) {
      return r.threadId === threadId;
    })[0];
  };
  const roles = p.rows.map(function (r) {
    return r.role;
  });
  t.check(asked.workers === 1000 && asked.arguments === 1 &&
          asked.debugger === 500,
          'the workers are asked within a second, with nothing to ask of ' +
          'children of their own; the debugger within half a second',
          JSON.stringify(asked));
  t.check(p.rows[0].pid === 4242 && p.rows[0].role === 'front process' &&
          p.rows[0].kind === 'process' &&
          p.rows[0].rssBytes === 100 * MIB &&
          p.rows[0].heapUsedBytes === 40 * MIB &&
          p.rows[0].cpuUserSeconds === 2 && !!p.rows[0].processWide,
          'the front process is first, with the process\'s resident size ' +
          'and CPU time — every thread\'s — and its main thread\'s heap, ' +
          'and says so', JSON.stringify(p.rows[0]));
  t.check(roles.indexOf('protocol worker thread 3') >= 0 &&
          roles.indexOf('hosted-surface worker thread 5') >= 0 &&
          roles.indexOf('protocol debugger api') >= 0,
          'each worker thread that answered is a row, named as a thread of ' +
          'its pool, and so is the debugger\'s api', roles.join());
  const w3 = byThread(3);
  const w5 = byThread(5);
  t.check(!!w3 && w3.kind === 'thread' && w3.pid === 4242 &&
          w3.heapUsedBytes === 30 * MIB && w3.heapTotalBytes === 60 * MIB &&
          w3.externalBytes === 1024 && w3.arrayBuffersBytes === 512 &&
          w3.uptimeSeconds === 60 && !!w5 && w5.heapUsedBytes === 20 * MIB,
          'a worker thread\'s row carries its own isolate\'s heap figures, ' +
          'as a thread of the front process', JSON.stringify(w3));
  t.check(!!w3 && w3.rssBytes === null && w3.cpuUserSeconds === null &&
          w3.cpuSystemSeconds === null && /front process/.test(
            w3.processWide || ''),
          'and NOT the resident size or CPU time it answered, which are the ' +
          'process\'s: it says where they are instead', JSON.stringify(w3));
  t.check(!roles.some(function (r) {
    return /post-quantum/.test(r);
  }), 'and no process is a post-quantum child (#363)', roles.join());
  const dbg = byPid(9002);
  t.check(dbg.source === 'process.memoryUsage()' && dbg.kind === 'process' &&
          dbg.rssBytes === 50 * MIB && dbg.heapUsedBytes === 25 * MIB &&
          dbg.heapTotalBytes === 50 * MIB && dbg.externalBytes === 1024 &&
          dbg.arrayBuffersBytes === 512 && dbg.uptimeSeconds === 90,
          'the debugger\'s api child that answered reports its own five ' +
          'figures and uptime', JSON.stringify(dbg));
  t.check(p.unanswered.length === 1 && p.unanswered[0].threadId === 4 &&
          p.unanswered[0].pid === 4242 &&
          /did not answer within 1000ms/.test(p.unanswered[0].why) &&
          /no \/proc entry of its own/.test(p.unanswered[0].why) &&
          !byThread(4),
          'the worker thread that did not answer is listed as unanswered — ' +
          'no /proc row, since a thread has none of its own — and one not ' +
          'yet ready is not asked', JSON.stringify(p.unanswered));
  t.equal(p.totals.rows, 4, 'four rows in all');
  t.equal(p.totals.processes, 2,
          'two of them processes: the front and the debugger\'s api');
  t.equal(p.totals.workerThreads, 2, 'and two worker threads');
  t.equal(p.totals.rssBytes, (100 + 50) * MIB,
          'the resident total adds the PROCESSES only — the threads\' ' +
          'answers carried the process\'s size again, and are not summed');
  t.equal(p.totals.processesWithRss, 2, 'two of them had a size');
  t.equal(p.totals.heapUsedBytes, (40 + 30 + 20 + 25) * MIB,
          'the heap total is every isolate that reported one');
  t.equal(p.totals.isolatesWithHeap, 4, 'four isolates reported a heap');
  t.check(/counted once for each/.test(p.totalsText) &&
          /THREADS of the front process/.test(p.totalsText),
          'and the page says shared pages are counted more than once, and ' +
          'that a thread\'s size is its process\'s', p.totalsText);
  t.check(/libuv/.test(p.totalsText),
          'and where post-quantum signing and scrypt went', p.totalsText);
  const html = made.instance.html(view);
  t.check(/thread 3 of pid 4242/.test(html) &&
          /1 worker thread\(s\) did not report: thread 4/.test(html),
          'the page names each worker as a thread of the front process, and ' +
          'the silent one by its thread', '');

  debuggerAnswers = false;
  view = await made.instance.nodeHealthView();
  p = view.processes;
  const silent = byPid(9002);
  t.check(!!silent && silent.rssBytes === 20 * MIB &&
          silent.peakRssBytes === 40 * MIB &&
          silent.heapUsedBytes === null &&
          silent.source === '/proc/9002/status' &&
          /did not answer within 500ms/.test(silent.notReported),
          'a child PROCESS that did not answer keeps its /proc row, heap ' +
          'null not zero, and says why', JSON.stringify(silent));
  t.equal(p.totals.isolatesWithHeap, 3,
          'and it is not counted among those that reported a heap');
  log.debug("Leaving checkEveryProcess().");
}

// ---------------------------------------------------------------------------
// 6. THE ECS TASK METADATA ENDPOINT.
// ---------------------------------------------------------------------------
async function checkEcs(t) {
  log.debug("Entering checkEcs().");
  t.log.info('=== 6. the ECS endpoint\'s own figures, as a cross-check ===');
  const asked = [];
  const answers = {
    '': { DockerId: 'abc123', Limits: { CPU: 1024, Memory: 2048 } },
    '/task': { Limits: { CPU: 1, Memory: 2048 } },
    '/task/stats': { abc123: {
      read: '2026-09-28T12:00:00Z',
      memory_stats: { usage: 700 * MIB, limit: 2048 * MIB },
      cpu_stats: { cpu_usage: { total_usage: 3000000000 },
                   system_cpu_usage: 20000000000, online_cpus: 2 },
      precpu_stats: { cpu_usage: { total_usage: 2500000000 },
                      system_cpu_usage: 18000000000 } },
      other: {} }
  };
  const made = anInstance(aCgroup(), {
    ecsUri: function () {
      return 'http://169.254.170.2/v4/abc123/';
    },
    fetchJson: function (url, ms) {
      asked.push(url + ' ' + ms);
      const suffix = url.replace('http://169.254.170.2/v4/abc123', '');
      return Promise.resolve(answers[suffix]);
    } });
  const view = await made.instance.nodeHealthView();
  const e = view.ecs;
  t.check(asked.length === 3 && asked.every(function (one) {
    return / 1000$/.test(one);
  }), 'the container, /task and /task/stats are each asked with a ' +
      'one-second bound', asked.join(', '));
  t.check(e.available === true && e.dockerId === 'abc123' &&
          e.taskLimits.cpuVcpus === 1 && e.taskLimits.memoryMiB === 2048,
          'the task\'s limits', JSON.stringify(e));
  t.check(e.stats.memoryUsageBytes === 700 * MIB &&
          e.stats.memoryLimitBytes === 2048 * MIB &&
          e.stats.cpuCoresUsed === 0.5 &&
          e.stats.cpuPercentOfTaskLimit === 50,
          'this container\'s stats: memory, and 0.5 CPUs of a one-vCPU task ' +
          'from the two samples docker keeps', JSON.stringify(e.stats));
  t.equal(e.unavailableText, null, 'and nothing said missing');
  log.debug("Leaving checkEcs().");
}

// THE PAGE AS THE STATIC CONSOLE DRAWS IT (#446): its `/admin-api`
// operation's answer drawn by its renderer (`tests/tools/console_page.js`).
// `format: 'json'` answers the operation's answer, which is what the page's
// `?format=json` was. Answers the status and the body.
const drawer = require('./tools/console_page.js')
  .consolePage(__dirname + '/..');

async function draw(query) {
  log.debug("Entering draw().");
  const asked = Object.assign({}, query || {});
  const wantsJson = asked.format === 'json';
  delete asked.format;
  const drawn = await drawer.draw('/admin/node-health', asked);
  log.debug("Leaving draw().");
  return { status: drawn.status,
           body: wantsJson ? JSON.stringify(drawn.json) : drawn.html };
}

async function checkTheChannelAndThePage(t) {
  log.debug("Entering checkTheChannelAndThePage().");
  t.log.info('=== 7. the channel carries a worker\'s memory; the page is ' +
             'drawn, pinned and a service page ===');
  const stubPath = path.join(os.tmpdir(), 'sts-stub-health-' + process.pid +
                             '.js');
  fs.writeFileSync(stubPath, STUB);
  const had = process.env.STS_WORKERS_REQUEST_COUNT;
  process.env.STS_WORKERS_REQUEST_COUNT = '1';
  requestPool.reset();
  requestPool.useWorkerModule(stubPath);
  try {
    requestPool.fork(PROTO, 0);
    t.check(await waitFor(function () {
      return requestPool.workerTable().some(function (one) {
        return one.ready;
      });
    }, 10000), 'a stub worker comes up', '');
    const entry = requestPool.workerTable().filter(function (w) {
      return w.ready;
    })[0];
    const answers = await requestPool.askWorkerPoolStatus(1000);
    const ids = Object.keys(answers);
    const one = ids.length === 1 ? answers[ids[0]] : null;
    t.check(!!one && one.memory && one.memory.heapUsed > 0 && !!one.cpu &&
            one.uptimeS === 1,
            'askWorkerPoolStatus() hands back the worker thread\'s memory, ' +
            'CPU time and uptime', JSON.stringify(answers));
    t.check(!!entry && ids[0] === String(entry.pid) &&
            entry.pid !== process.pid,
            'keyed by its threadId, the pool\'s id for it — not the pid ' +
            'every thread shares',
            JSON.stringify({ ids: ids, pid: entry && entry.pid }));
    const view = await nodeHealthAdmin.nodeHealthView();
    t.check(view.processes.rows.some(function (r) {
      return r.kind === 'thread' &&
             r.role === 'protocol worker thread ' + (entry && entry.pid) &&
             r.pid === process.pid && r.heapUsedBytes > 0 &&
             r.rssBytes === null;
    }), 'the real page lists that worker as a thread of this process, with ' +
    'its heap and not the process\'s resident size again',
    JSON.stringify(view.processes.rows));
    // THE GARBAGE COLLECTION OVER THE SAME CHANNEL (#611).
    const collectedThere = await requestPool.collectWorkerGarbage(null, 5000);
    const theirs = entry ? collectedThere.answers[entry.pid] : null;
    t.check(!!entry && collectedThere.asked.length === 1 &&
            collectedThere.asked[0] === entry.pid && !!theirs &&
            theirs.ok === true && theirs.heapUsedBeforeBytes > 0 &&
            typeof theirs.durationMs === 'number',
            'collectWorkerGarbage() asks the worker thread, which collects ' +
            'its own isolate and answers its heap before and after (#611)',
            JSON.stringify(collectedThere));
    const pressed = await nodeHealthAdmin.collectGarbage(
      { action: 'collect-garbage', target: 'all' }, 'tester');
    t.check(pressed.ok && pressed.status === HttpStatus.OK &&
            pressed.rows.length === 2 && pressed.rows[0].kind === 'process' &&
            pressed.rows[0].pid === process.pid && pressed.rows[0].ok &&
            pressed.rows[1].kind === 'thread' &&
            pressed.rows[1].threadId === (entry && entry.pid) &&
            pressed.rows[1].ok && pressed.unanswered.length === 0,
            'the real collectGarbage() collects the front process\'s main ' +
            'thread and the worker thread, a row each',
            JSON.stringify(pressed).slice(0, 600));
  } finally {
    await requestPool.stop(3000);
    requestPool.reset();
    if (had === undefined) {
      delete process.env.STS_WORKERS_REQUEST_COUNT;
    } else {
      process.env.STS_WORKERS_REQUEST_COUNT = had;
    }
    try {
      fs.unlinkSync(stubPath);
    } catch (e) {
      log.debug("Caught in checkTheChannelAndThePage(): " +
                ((e && e.message) || e));
    }
  }
  // The real worker sends what the stub sends: its compiled source, read as
  // a statement (the tests image compiled request_worker.ts beside it).
  const compiled = path.join(__dirname, '..', 'common', 'request_worker.js');
  const source = fs.readFileSync(fs.existsSync(compiled)
    ? compiled : compiled.replace(/\.js$/, '.ts'), 'utf8');
  // The method's definition, not the call to it in the message handler.
  const at = source.search(/reportPoolStatus\(message[^)]*\)[^{;]*\{/);
  const body = at < 0 ? '' : source.slice(at);
  t.check(/process\.memoryUsage\(\)/.test(body.slice(0, 3000)) &&
          /memory:\s*memory,\s*cpu:\s*cpu/.test(body.slice(0, 3000)) &&
          /pid:\s*WorkerChannel\.id\(\)/.test(body.slice(0, 3000)),
          'request_worker.ts answers { poolStatus } with its memoryUsage() ' +
          'and cpuUsage(), under its thread\'s id (#364)', '');
  // And `{ collectGarbage }` (#611) with its own isolate's collection.
  const gcAt = source.search(/collectGarbage\(message[^)]*\)[^{;]*\{/);
  const gcBody = gcAt < 0 ? '' : source.slice(gcAt, gcAt + 2000);
  t.check(/HeapCollector\.collect\(/.test(gcBody) &&
          /collectGarbage:\s*true/.test(gcBody) &&
          /pid:\s*WorkerChannel\.id\(\)/.test(gcBody) &&
          /collection:\s*collection/.test(gcBody),
          'request_worker.ts answers { collectGarbage } with a collection of ' +
          'its own isolate, under its thread\'s id (#611)', '');

  const page = await draw({});
  t.check(!!page && page.status === HttpStatus.OK && /id="cpu"/.test(page
    .body) &&
          /id="memory"/.test(page.body) && /id="processes"/.test(page.body) &&
          /id="ecs"/.test(page.body) && /id="machine"/.test(page.body),
          'the page draws its five sections', page ? page.body.slice(0, 300)
                                                    : 'no page');
  t.check(!!page && /ECS_CONTAINER_METADATA_URI_V4 is not set/.test(
    page.body) === !process.env.ECS_CONTAINER_METADATA_URI_V4,
  'here, with no ECS endpoint, the page says so in words', '');
  const asJson = await draw({ format: 'json' });
  const parsed = asJson ? JSON.parse(asJson.body) : {};
  t.check(parsed.scope === 'node' && parsed.pid === process.pid &&
          parsed.processes.rows[0].role === 'front process' &&
          (parsed.cpu.available || !!parsed.cpu.unavailableText) &&
          (parsed.memory.available || !!parsed.memory.unavailableText),
          '?format=json answers the view, naming the node\'s front process',
          JSON.stringify({ cpu: parsed.cpu, memory: parsed.memory }));
  const had2 = process.env.STS_WORKERS_DISPATCH;
  process.env.STS_WORKERS_DISPATCH = '*';
  try {
    t.check(requestPool.dispatched('/admin/caches') === true &&
            requestPool.dispatched('/admin/node-health') === false &&
            requestPool.dispatched('/realm/acme/admin/node-health') ===
              false &&
            requestPool.dispatched('/admin-api/node-health') === false &&
            requestPool.dispatched(
              '/admin-api/node-health/collect-garbage') === false,
            'with workers.dispatch=* the page, its API and its garbage ' +
            'collection are still answered by the front process', '');
  } finally {
    if (had2 === undefined) {
      delete process.env.STS_WORKERS_DISPATCH;
    } else {
      process.env.STS_WORKERS_DISPATCH = had2;
    }
  }
  t.check(adminScope.pageIsService('/admin/node-health'),
          '/admin/node-health is a service page', '');
  const refusal = adminScope.refusalFor(
    { authority: 'realm', identityRealm: 'acme' }, '/admin/node-health',
    null, {});
  t.check(!!refusal && refusal.reason === 'service_page',
          'a realm administrator is refused it', JSON.stringify(refusal));
  log.debug("Leaving checkTheChannelAndThePage().");
}

// ---------------------------------------------------------------------------
// 9. CGROUP V1, AND THE ECS TASK'S FIGURES (#329, as Fargate has it).
// ---------------------------------------------------------------------------
// A cgroup v1 container: a hierarchy per controller, `cpu,cpuacct` shared,
// each mounted at the container's own cgroup, and `/proc/self/cgroup`
// naming paths under them that do not exist inside it.
function aV1Cgroup(overrides) {
  log.debug("Entering aV1Cgroup().");
  const files = Object.assign({
    'memory/memory.usage_in_bytes': String(512 * MIB) + '\n',
    'memory/memory.limit_in_bytes': String(1024 * MIB) + '\n',
    'memory/memory.max_usage_in_bytes': String(700 * MIB) + '\n',
    'memory/memory.stat': 'cache ' + (90 * MIB) + '\nrss ' + (290 * MIB) +
      '\ntotal_cache ' + (100 * MIB) + '\ntotal_rss ' + (300 * MIB) + '\n',
    'memory/memory.oom_control': 'oom_kill_disable 0\nunder_oom 0\n' +
      'oom_kill 1\n',
    'memory/memory.kmem.usage_in_bytes': String(10 * MIB) + '\n',
    'cpu,cpuacct/cpuacct.usage': '10000000000\n',
    'cpu,cpuacct/cpu.cfs_quota_us': '200000\n',
    'cpu,cpuacct/cpu.cfs_period_us': '100000\n',
    'cpu,cpuacct/cpu.stat': 'nr_periods 100\nnr_throttled 4\n' +
      'throttled_time 2000000000\n'
  }, overrides || {});
  Object.keys(files).forEach(function (name) {
    if (files[name] === null) {
      delete files[name];
    }
  });
  log.debug("Leaving aV1Cgroup().");
  return tree(files);
}

const V1_SELF = '12:memory:/ecs/task/container\n' +
                '4:cpu,cpuacct:/ecs/task/container\n' +
                '1:name=systemd:/ecs/task/container\n';

// The ECS agent as Fargate answers: a two-vCPU, 8 GiB task whose container
// has no memory limit of its own (the agent's number near 2^63).
function anEcs(opts) {
  log.debug("Entering anEcs().");
  const o = opts || {};
  const answers = {
    '': { DockerId: 'c1', Limits: { CPU: 2 } },
    '/task': { Limits: { CPU: 2, Memory: 8192 } },
    '/task/stats': { c1: {
      memory_stats: { usage: 3019096064, limit: 9223372036854772000 },
      cpu_stats: { cpu_usage: { total_usage: 1112000000 },
                   system_cpu_usage: 40000000000, online_cpus: 2 },
      precpu_stats: { cpu_usage: { total_usage: 1000000000 },
                      system_cpu_usage: 36000000000 } } }
  };
  log.debug("Leaving anEcs().");
  return {
    ecsUri: function () {
      return 'http://169.254.170.2/v4/c1';
    },
    fetchJson: function (url) {
      if (o.fails) {
        return Promise.reject(new Error('timeout'));
      }
      return Promise.resolve(answers[url.replace(
        'http://169.254.170.2/v4/c1', '')]);
    }
  };
}

async function checkV1AndEcs(t) {
  log.debug("Entering checkV1AndEcs().");
  t.log.info('=== 9. cgroup v1, the task\'s limits where the cgroup has ' +
             'none, and the ECS agent\'s figures where there is no cgroup ===');
  // (a) cgroup v1 arithmetic.
  let dir = aV1Cgroup();
  let made = anInstance(dir, { procRoot: tree({ 'self/cgroup': V1_SELF }) });
  made.clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu,cpuacct', 'cpuacct.usage'),
                     '10500000000\n');
  };
  let view = await made.instance.nodeHealthView();
  t.check(view.cgroupVersion === 1 && view.cpu.cgroupVersion === 1 &&
          view.memory.cgroupVersion === 1 &&
          view.cgroup === path.join(dir, 'memory'),
          'a cgroup v1 container is found through its controller-named ' +
          'hierarchies, and says it is v1', JSON.stringify({
            v: view.cgroupVersion, cgroup: view.cgroup }));
  t.check(view.cpu.available && view.cpu.limitVcpus === 2 &&
          view.cpu.coresUsed === 1 && view.cpu.utilisationPercent === 50 &&
          view.cpu.usageSeconds === 10.5 &&
          view.cpu.throttling.throttledPercentOfPeriods === 4 &&
          view.cpu.throttling.throttledSeconds === 2 &&
          /cgroup v1, cpu\.cfs_quota_us \/ cpu\.cfs_period_us/.test(
            view.cpu.limitText),
          'v1 CPU: cpuacct.usage in nanoseconds over the window against ' +
          'cfs_quota_us / cfs_period_us (1 CPU of 2 is 50 %), throttled_time ' +
          'in nanoseconds', JSON.stringify(view.cpu));
  t.check(view.memory.available && view.memory.currentBytes === 512 * MIB &&
          view.memory.limitBytes === 1024 * MIB &&
          view.memory.utilisationPercent === 50 &&
          view.memory.anonBytes === 300 * MIB &&
          view.memory.fileBytes === 100 * MIB &&
          view.memory.peakBytes === 700 * MIB &&
          view.memory.kernelBytes === 10 * MIB &&
          view.memory.oomKills === 1 &&
          /memory\.limit_in_bytes/.test(view.memory.limitText),
          'v1 memory: usage_in_bytes against limit_in_bytes, total_rss and ' +
          'total_cache, max_usage_in_bytes as the peak, oom_control\'s ' +
          'oom_kill', JSON.stringify(view.memory));
  // (b) v1 with no limit and no quota, on ECS: the task's limits.
  dir = aV1Cgroup({ 'memory/memory.limit_in_bytes': '9223372036854771712\n',
                    'cpu,cpuacct/cpu.cfs_quota_us': '-1\n' });
  made = anInstance(dir, Object.assign({
    procRoot: tree({ 'self/cgroup': V1_SELF }) }, anEcs()));
  made.clock.onSleep = function () {
    fs.writeFileSync(path.join(dir, 'cpu,cpuacct', 'cpuacct.usage'),
                     '10500000000\n');
  };
  view = await made.instance.nodeHealthView();
  t.check(view.memory.limitBytes === 8192 * MIB &&
          view.memory.limitSource === 'ecs-task' &&
          view.memory.utilisationPercent === 6.3 &&
          /ECS TASK's, 8192 MiB/.test(view.memory.limitText),
          'v1\'s "no limit" sentinel falls back to the ECS task\'s 8 GiB, ' +
          'and says so (512 MiB is 6.3 %)', JSON.stringify(view.memory));
  t.check(view.cpu.limitVcpus === null && view.cpu.percentOfVcpus === 2 &&
          view.cpu.limitSource === 'ecs-task' &&
          view.cpu.utilisationPercent === 50 &&
          /ECS TASK's 2 vCPU/.test(view.cpu.limitText),
          'a quota of -1 falls back to the ECS task\'s 2 vCPU',
          JSON.stringify(view.cpu));
  t.check(view.ecs.stats.memoryLimitBytes === null &&
          view.ecs.stats.memoryLimitUnlimited === true,
          'the agent\'s own "no limit" number is said as none, not drawn',
          JSON.stringify(view.ecs.stats));
  const v1Node = view;
  // (c) No cgroup at all, on ECS: the agent's figures, labelled as its.
  made = anInstance(tree({ 'nothing': '' }), anEcs());
  view = await made.instance.nodeHealthView();
  t.check(view.memory.available && view.memory.fromEcs === true &&
          view.memory.currentBytes === 3019096064 &&
          view.memory.limitBytes === 8192 * MIB &&
          view.memory.utilisationPercent === 35.1 &&
          /ECS agent/.test(view.memory.limitText) &&
          /no cgroup/.test(view.memory.cgroupUnavailableText),
          'no cgroup: memory from the ECS agent, against the task\'s ' +
          'limit, labelled as ECS\'s', JSON.stringify(view.memory));
  t.check(view.cpu.available && view.cpu.fromEcs === true &&
          view.cpu.coresUsed === 0.056 && view.cpu.percentOfVcpus === 2 &&
          view.cpu.utilisationPercent === 2.8 && view.cpu.sampled === 'ecs',
          'and CPU from the agent\'s two samples, against the task\'s ' +
          '2 vCPU (0.056 of 2 is 2.8 %)', JSON.stringify(view.cpu));
  const page = await (async function () {
    return made.instance.html(view);
  })();
  t.check(/ECS agent/.test(page) && !/Not available/.test(
    page.slice(page.indexOf('id="cpu"'), page.indexOf('id="processes"'))),
          'the page draws both from the agent, not as unavailable', '');
  // (d) The cluster's totals use whichever each node reported.
  const totals = NodeHealthAdmin.totalsOf([
    { name: 'a', state: 'live', view: v1Node },
    { name: 'b', state: 'live', view: view }]);
  t.check(totals.memoryNodes === 2 &&
          totals.memoryUsedBytes === 512 * MIB + 3019096064 &&
          totals.memoryLimitBytes === 16384 * MIB &&
          totals.cpuNodes === 2 && totals.cpuOf === 4 &&
          totals.cpuCoresUsed === 1.056,
          'the cluster totals add a v1 node with the task\'s limit and an ' +
          'ECS-only node', JSON.stringify(totals));
  // (e) No cgroup and no ECS: still unavailable, in words.
  made = anInstance(tree({ 'nothing': '' }), anEcs({ fails: true }));
  view = await made.instance.nodeHealthView();
  t.check(!view.memory.available && !view.cpu.available &&
          /no cgroup/.test(view.memory.unavailableText),
          'no cgroup and an ECS endpoint that does not answer: unavailable, ' +
          'said', view.memory.unavailableText);
  log.debug("Leaving checkV1AndEcs().");
}

// ---------------------------------------------------------------------------
// 10. THE GARBAGE COLLECTION (#611).
// ---------------------------------------------------------------------------
// A collection as `common/heap_collector.ts` answers one.
function aCollection(freedMib, ok) {
  log.debug("Entering aCollection().");
  log.debug("Leaving aCollection().");
  if (ok === false) {
    return { ok: false, heapUsedBeforeBytes: null,
             heapTotalBeforeBytes: null, heapUsedAfterBytes: null,
             heapTotalAfterBytes: null, freedBytes: null, durationMs: null,
             error: 'gc could not be obtained: no' };
  }
  return { ok: true, heapUsedBeforeBytes: (20 + freedMib) * MIB,
           heapTotalBeforeBytes: 40 * MIB, heapUsedAfterBytes: 20 * MIB,
           heapTotalAfterBytes: 38 * MIB, freedBytes: freedMib * MIB,
           durationMs: freedMib, error: null };
}

// An instance whose pool has two ready worker threads (7, protocol; 9,
// hosted-surface) and one that is not ready (11); worker 7 answers a
// collection and worker 9 does not. Every question and audit row is kept.
function aCollectingInstance(front) {
  log.debug("Entering aCollectingInstance().");
  const seen = { asked: [], fronts: 0, rows: [] };
  const made = anInstance(tree({ 'nothing': '' }), {
    requestPool: function () {
      return {
        stats: function () {
          return { workers: [{ pid: 7, ready: true, pool: 'protocol' },
                             { pid: 9, ready: true, pool: 'surfaces' },
                             { pid: 11, ready: false, pool: 'protocol' }] };
        },
        askWorkerPoolStatus: function () {
          return Promise.resolve({});
        },
        collectWorkerGarbage: function (ids, ms) {
          seen.asked.push({ ids: ids.slice(), ms: ms });
          const answers = {};
          if (ids.indexOf('7') >= 0) {
            answers['7'] = aCollection(5);
          }
          return Promise.resolve({ asked: ids.map(Number),
                                   answers: answers });
        }
      };
    },
    collectHere: function () {
      seen.fronts++;
      return front || aCollection(3);
    },
    audit: function () {
      return { record: function (row) {
        seen.rows.push(row);
      } };
    }
  });
  log.debug("Leaving aCollectingInstance().");
  return { instance: made.instance, seen: seen };
}

async function checkTheCollection(t) {
  log.debug("Entering checkTheCollection().");
  t.log.info('=== 10. a full garbage collection, on demand (#611) ===');
  let made = aCollectingInstance();
  let r = await made.instance.collectGarbage({ action: 'collect-garbage' },
                                             'alice');
  t.check(r.ok && r.status === HttpStatus.OK && r.target === 'all' &&
          made.seen.asked.length === 1 &&
          made.seen.asked[0].ids.join(',') === '7,9' &&
          made.seen.asked[0].ms === 10000 && made.seen.fronts === 1,
          'no target is all: every READY worker thread asked (not 11), ' +
          'bounded at ten seconds, and the front collected',
          JSON.stringify(made.seen.asked));
  t.check(r.rows.length === 2 && r.rows[0].kind === 'process' &&
          r.rows[0].role === 'front process' && r.rows[0].threadId === null &&
          r.rows[1].kind === 'thread' && r.rows[1].threadId === 7 &&
          r.rows[1].role === 'protocol worker thread 7' &&
          r.rows[1].freedBytes === 5 * MIB,
          'a row for the front process and one for the thread that answered',
          JSON.stringify(r.rows));
  t.check(r.unanswered.length === 1 && r.unanswered[0].threadId === 9 &&
          r.unanswered[0].role === 'hosted-surface worker thread 9' &&
          /did not answer within 10000ms/.test(r.unanswered[0].why),
          'the silent thread is listed as unanswered, with its role',
          JSON.stringify(r.unanswered));
  t.check(r.totals.collected === 2 && r.totals.freedBytes === 8 * MIB &&
          r.totals.longestPauseMs === 5 && r.totals.unanswered === 1,
          'the totals add what was freed and keep the longest pause',
          JSON.stringify(r.totals));
  const row = made.seen.rows[0];
  t.check(made.seen.rows.length === 1 && !!row &&
          row.action === 'node-health.collect-garbage' &&
          row.actor === 'alice' && row.errorCode === 'STS-CORE-0159' &&
          row.outcome === 'error' && row.detail.unanswered === 1 &&
          row.detail.freedBytes === 8 * MIB,
          'ONE audit row for the press, its code STS-CORE-0159 for the ' +
          'silent thread', JSON.stringify(row));
  t.check(r.errorCode === 'STS-CORE-0159',
          'and the answer carries the code for the API to mark', '');

  made = aCollectingInstance();
  r = await made.instance.collectGarbage({ action: 'collect-garbage',
                                           target: 'front' }, 'alice');
  t.check(r.ok && made.seen.asked.length === 0 && r.rows.length === 1 &&
          r.rows[0].kind === 'process' && !made.seen.rows[0].errorCode &&
          made.seen.rows[0].outcome === 'success',
          'front: the front process alone, no worker asked, a clean row',
          JSON.stringify(made.seen.rows[0]));

  made = aCollectingInstance();
  r = await made.instance.collectGarbage({ action: 'collect-garbage',
                                           target: 7 }, 'alice');
  t.check(r.ok && made.seen.fronts === 0 &&
          made.seen.asked[0].ids.join(',') === '7' && r.rows.length === 1 &&
          r.rows[0].threadId === 7,
          'a threadId (as a number too): that thread alone, not the front',
          JSON.stringify(r.rows));

  const refusals = [
    [{ action: 'collect-garbage', target: '11' }, 404,
     /no ready worker thread 11; it has 7, 9\./, 'a thread that is not ready'],
    [{ action: 'collect-garbage', target: '4242' }, 404,
     /no ready worker thread 4242/, 'a thread this node does not have'],
    [{ action: 'collect-garbage', target: 'everything' }, 400,
     /none of all, front or a worker thread's threadId/, 'a malformed target'],
    [{ action: 'nope' }, 400,
     /^Unknown action "nope"\. There is one: collect-garbage\.$/,
     'an unknown action']
  ];
  for (let i = 0; i < refusals.length; i++) {
    made = aCollectingInstance();
    r = await made.instance.collectGarbage(refusals[i][0], 'alice');
    t.check(!r.ok && r.status === refusals[i][1] &&
            r.errorCode === 'STS-CORE-0160' &&
            refusals[i][2].test(r.errors[0]) && made.seen.fronts === 0 &&
            made.seen.asked.length === 0 && made.seen.rows.length === 0,
            refusals[i][3] + ' is refused ' + refusals[i][1] +
            ' (STS-CORE-0160) with nothing collected', JSON.stringify(r));
  }

  made = aCollectingInstance(aCollection(0, false));
  r = await made.instance.collectGarbage({ action: 'collect-garbage',
                                           target: 'front' }, 'alice');
  t.check(!r.ok && r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-CORE-0158' &&
          /gc could not be obtained/.test(r.errors[0]) &&
          made.seen.rows[0].errorCode === 'STS-CORE-0158',
          'a front process that cannot collect, alone: 500, STS-CORE-0158, ' +
          'and the audit row says so', JSON.stringify(r).slice(0, 400));
  made = aCollectingInstance(aCollection(0, false));
  r = await made.instance.collectGarbage({ action: 'collect-garbage' },
                                         'alice');
  t.check(r.ok && r.status === HttpStatus.OK && !r.rows[0].ok &&
          r.rows[1].ok && made.seen.rows[0].errorCode === 'STS-CORE-0158',
          'with the workers asked too: 200, the front\'s row says why, the ' +
          'row is STS-CORE-0158', JSON.stringify(r.rows));

  // THE PAGE (#611): the buttons for a reader who may write, none
  // otherwise, and the answer drawn in place by the runtime's redraw.
  // The server's translator is the renderers' default once i18n is loaded,
  // so the page is drawn in English here.
  require('../common/i18n');
  const Page = require('../admin-ui/web_node_health');
  const WebAnswers = require('../admin-ui/web_answers');
  const kit = require('../admin-ui/web_kit');
  const view = JSON.parse(JSON.stringify(
    await anInstance(aCgroup()).instance.nodeHealthView()));
  const writer = Page.render(view, kit.context({}, true));
  const reader = Page.render(view, kit.context({}, false));
  t.check(/<form method="post" action="\/admin\/node-health"/.test(writer) &&
          /name="action" value="collect-garbage"/.test(writer) &&
          /id="gc-collect-all"/.test(writer) &&
          /name="target" value="all"/.test(writer) &&
          /id="gc-collect-front"/.test(writer) &&
          /stops the thread it runs in/.test(writer),
          'a reader who may write gets Collect all, the front process\'s ' +
          'Collect, and the sentence saying what a collection stops', '');
  t.check(!/collect-garbage/.test(reader) && !/gc-collect/.test(reader),
          'a reader who may not write gets no button', '');
  const answer = JSON.parse(JSON.stringify(Object.assign({}, r,
    { ok: true })));
  const again = WebAnswers.redraw('/admin/node-health', 'collect-garbage',
                                  {}, answer, view);
  const drawn = again ? Page.render(again.json, kit.context({}, true)) : '';
  t.check(!!again && again.banner === '' &&
          again.json.state.collected.rows.length === 2 &&
          /id="gc-result"/.test(drawn) &&
          /gc could not be obtained/.test(drawn),
          'the runtime draws the answer in place: a row per isolate above ' +
          'the table, a failed isolate\'s reason in it', drawn.slice(0, 200));
  const refused = WebAnswers.redraw('/admin/node-health', 'collect-garbage',
    {}, { ok: false, errors: ['This node has no ready worker thread 4.'] },
    view);
  t.check(!!refused && /no ready worker thread 4/.test(refused.banner) &&
          !refused.json.state.collected,
          'a refusal is drawn in the strip, in the server\'s words',
          refused ? refused.banner : 'no redraw');
  log.debug("Leaving checkTheCollection().");
}

async function run(t) {
  log.debug("Entering run().");
  await checkTheArithmetic(t);
  await checkNoLimits(t);
  await checkUnavailable(t);
  await checkOwnCgroup(t);
  await checkEveryProcess(t);
  await checkEcs(t);
  await checkV1AndEcs(t);
  await checkTheCollection(t);
  try {
    await checkTheChannelAndThePage(t);
  } finally {
    tempDirs.forEach(function (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'node_health_page',
  describe: 'Monitoring → Node Health (#329): CPU utilisation from cpu.stat ' +
            'against cpu.max, memory against memory.max, a source that is ' +
            'not there said in words, every process and worker thread of ' +
            'the node counted with its memory — a thread\'s heap its own, ' +
            'its resident size and CPU the process\'s (#364), the ECS ' +
            'cross-check, the channel, and the page pinned to the front ' +
            'process and refused to a realm administrator',
  run: run
};
