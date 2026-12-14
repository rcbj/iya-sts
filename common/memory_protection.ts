// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: memory_protection.ts
//
// ---------------------------------------------------------------------------
// WHAT THIS PROCESS DOES SO THAT KEY MATERIAL IN ITS MEMORY IS EXPOSED AS
// LITTLE AS IT CAN BE (ASVS 5.0.0 11.7.2, 2026-11-30). rcbj approved four
// measures; two of them are here, one is `keystore.js`'s, and one is
// everywhere a key is loaded:
//
//   1. **OPENSSL'S SECURE HEAP.** node started with `--secure-heap=<n>` gives
//      OpenSSL a separate arena — mmap'd, guard pages either side, mlock'd
//      where RLIMIT_MEMLOCK allows, excluded from a core dump
//      (MADV_DONTDUMP) and zeroed when freed — and OpenSSL puts the private
//      half of every asymmetric key it parses there (the BIGNUMs of an RSA,
//      EC or DH key). One flag covers every thread: the request workers are
//      `worker_threads` Workers sharing the process's OpenSSL, and a Worker
//      inherits the flag in `execArgv` (measured on node 24.22.1: the worker
//      reports the same arena). `keys.secureHeapBytes` sets the size
//      (`STS_KEYS_SECURE_HEAP_BYTES`), 64 MiB by default; 0 turns it off.
//   2. **NO CORE DUMP.** RLIMIT_CORE is 0 for the service process. Node has
//      no setrlimit(), so the front process restarts itself through
//      `/bin/sh -c 'ulimit -c 0 && exec …'` (`process_memory.ts`'s re-exec,
//      which it already makes for the heap limit) where the limit is not
//      already 0; `docker-compose.yml` and the ECS task definition set
//      `ulimits: core: 0` as well.
//   3. KEYS AS KeyObjects (`crypto.js`, `keystore.js`), and 4. DATA KEYS
//      DROPPED WHILE IDLE (`keystore.js`'s `evictIdleDeks()`, run by this
//      file's per-process job).
//
// **THE SIZE, AND WHY IT IS LARGE.** OpenSSL 3 does NOT fall back to the
// ordinary heap when the arena is full: a key that will not fit does not
// PARSE (measured: a 64 KiB arena took 71 RSA-2048 keys and refused the 72nd
// with `DECODER routines::unsupported`). So the size has to cover every
// private key every thread of the process holds parsed at once — about 0.9
// KiB per RSA-2048 key, less for a curve — plus what TLS handshakes allocate
// in flight. A realm parses some twenty keys, in each thread that signs for
// it; a thousand realms across five threads all resident (development mode,
// or `keys.plaintextRetention: resident`) is about 35 MiB. 64 MiB leaves
// room, and an arena that is not touched costs no resident memory: where
// mlock is refused (Docker's default RLIMIT_MEMLOCK is 8 MiB) the pages are
// mapped lazily. The per-process job warns (`STS-KEYS-0250`) once the arena
// is 80 % used, before a parse fails.
//
// **WHAT IS NOT DONE, AND CANNOT BE FROM HERE.** prctl(PR_SET_DUMPABLE, 0)
// is not reachable from node, so `/proc/<pid>/mem` and ptrace stay open to
// the same user and to root; a kernel whose core_pattern pipes to a handler
// (systemd-coredump, apport) is asked by the kernel whatever RLIMIT_CORE
// says for a pipe; a secret KeyObject (an AES key, an HMAC key) is node's
// allocation, not OpenSSL's secure heap; and the key-encryption key stays
// resident unless it is in a KMS or an HSM. `docs/v1.2.0/key-management.md`
// says each of these to an operator.
//
// A static utility class. It requires `fs`, `bunyan`, `config` and the
// error-code table at load, so `process_memory.ts` can ask it before
// anything else is loaded; `crypto` and `keystore` only when the status or
// the job asks.
// ---------------------------------------------------------------------------

import fs = require('fs');
import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');

let logLevelProblem: any = null;
const log = bunyan.createLogger({
  name: 'memory_protection',
  level: (function (): any {
    try {
      return config.value('global.logLevel') || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level could be read, so info: ' +
            ((logLevelProblem && logLevelProblem.message) || logLevelProblem));
}

const HEAP_FLAG = '--secure-heap';
const HEAP_MIN_FLAG = '--secure-heap-min';
// The smallest allocation the arena hands out. A power of two, as OpenSSL
// requires; 64 keeps its two bitmaps at an eighth of a MiB for 64 MiB, where
// 2 (node's default) would make them 8 MiB of ordinary heap.
import CommonProperties = require('./properties');
const HEAP_MIN = CommonProperties.HEAP_MIN;
const DEFAULT_BYTES = CommonProperties.DEFAULT_BYTES;
const MAX_BYTES = CommonProperties.MAX_BYTES;
const NEARLY_FULL = CommonProperties.NEARLY_FULL;
const JOB = 'keys.memory-residency';
const SHELL = '/bin/sh';
const LIMITS_FILE = '/proc/self/limits';
const STATUS_FILE = '/proc/self/status';

type Reader = (file: string) => string;

/**
 * A resource limit as `/proc/self/limits` states it: a number of bytes, or
 * null for unlimited.
 */
interface Limit {
  soft: number | null;
  hard: number | null;
}

let nearlyFullSaid = false;

/**
 * The secure heap and the core-dump limit: what the front process is
 * restarted with, what this process holds, and the per-process job. A
 * static utility class.
 */
class MemoryProtection {
  /**
   * The secure heap's size asked for: `keys.secureHeapBytes`, rounded down
   * to a power of two (OpenSSL takes nothing else) and at most 1 GiB; 0 when
   * it is off.
   *
   * @returns bytes, or 0
   */
  static wantedBytes(): number {
    log.debug("Entering MemoryProtection.wantedBytes().");
    let asked = DEFAULT_BYTES;
    try {
      const raw = config.value('keys.secureHeapBytes');
      asked = raw === undefined || raw === null || raw === ''
        ? DEFAULT_BYTES : Number(raw);
    } catch (e) {
      log.debug("Caught in MemoryProtection.wantedBytes(): " +
                ((e && e.message) || e));
      asked = DEFAULT_BYTES;
    }
    log.debug("Leaving MemoryProtection.wantedBytes().");
    return MemoryProtection.bytesFrom(asked);
  }

  /**
   * A size as OpenSSL takes it: rounded down to a power of two, at most
   * 1 GiB and at least twice the smallest allocation; 0 for a size that is
   * not a positive number. A decision over its argument.
   *
   * @param asked - the size asked for
   * @returns bytes, or 0
   */
  static bytesFrom(asked: number): number {
    log.debug("Entering MemoryProtection.bytesFrom().");
    if (!isFinite(asked) || asked <= 0) {
      log.debug("Leaving MemoryProtection.bytesFrom(). Off.");
      return 0;
    }
    const capped = Math.min(MAX_BYTES, Math.floor(asked));
    const power = Math.pow(2, Math.floor(Math.log2(capped)));
    log.debug("Leaving MemoryProtection.bytesFrom().");
    return Math.max(HEAP_MIN * 2, power);
  }

  /**
   * Whether an operator already put `--secure-heap` on the command line or
   * in NODE_OPTIONS; it is then left alone.
   *
   * @param argv - the node options (`process.execArgv`)
   * @param nodeOptions - NODE_OPTIONS
   * @returns true when the flag is there
   */
  static operatorFlag(argv: string[], nodeOptions: string): boolean {
    log.debug("Entering MemoryProtection.operatorFlag().");
    const words = (argv || []).concat(String(nodeOptions || '').split(/\s+/));
    const found = words.some(function (w: string): boolean {
      return w === HEAP_FLAG || w.indexOf(HEAP_FLAG + '=') === 0;
    });
    log.debug("Leaving MemoryProtection.operatorFlag(). " + found);
    return found;
  }

  /**
   * The flags the front process is restarted with for the secure heap: none
   * when it is off or the operator set it.
   *
   * @param argv - optional; the node options, `process.execArgv` by default
   * @param nodeOptions - optional; NODE_OPTIONS by default
   * @param size - optional; the size, `wantedBytes()` by default
   * @returns the flags
   */
  static heapArgs(argv?: string[], nodeOptions?: string,
                  size?: number): string[] {
    log.debug("Entering MemoryProtection.heapArgs().");
    const bytes = size === undefined ? MemoryProtection.wantedBytes() : size;
    if (!bytes || MemoryProtection.operatorFlag(
      argv || process.execArgv,
      nodeOptions === undefined ? (process.env.NODE_OPTIONS || '')
                                : nodeOptions)) {
      log.debug("Leaving MemoryProtection.heapArgs(). None.");
      return [];
    }
    log.debug("Leaving MemoryProtection.heapArgs().");
    return [HEAP_FLAG + '=' + bytes, HEAP_MIN_FLAG + '=' + HEAP_MIN];
  }

  /**
   * Reads a file as text; the default reader below.
   *
   * @param file - the path
   * @returns its contents
   */
  static readText(file: string): string {
    log.debug("Entering MemoryProtection.readText().");
    log.debug("Leaving MemoryProtection.readText().");
    return fs.readFileSync(file, 'utf8');
  }

  /**
   * One limit from `/proc/self/limits`.
   *
   * @param name - its name there: `Max core file size`, `Max locked memory`
   * @param read - optional; reads a file, for tests
   * @returns the limit, or null where the file cannot be read (not Linux)
   */
  static limit(name: string, read?: Reader): Limit | null {
    log.debug("Entering MemoryProtection.limit(). " + name);
    let text = '';
    try {
      text = (read || MemoryProtection.readText)(LIMITS_FILE);
    } catch (e) {
      log.debug("Caught in MemoryProtection.limit(): " +
                ((e && e.message) || e));
      log.debug("Leaving MemoryProtection.limit(). Not readable.");
      return null;
    }
    const line = String(text).split('\n').filter(function (one: string) {
      return one.indexOf(name) === 0;
    })[0];
    if (!line) {
      log.debug("Leaving MemoryProtection.limit(). Not listed.");
      return null;
    }
    const words = line.slice(name.length).trim().split(/\s+/);
    const value = function (word: string): number | null {
      return word === 'unlimited' ? null : Number(word);
    };
    log.debug("Leaving MemoryProtection.limit().");
    return { soft: value(words[0]), hard: value(words[1]) };
  }

  /**
   * How much of this process's memory is LOCKED (`VmLck` in
   * `/proc/self/status`), in bytes: what tells a secure heap that mlock(2)
   * took from one it refused. Node says only "Unable to memory map openssl
   * secure heap." on standard error, and goes on with the arena unlocked.
   *
   * @param read - optional; reads a file, for tests
   * @returns bytes, or null where the file cannot be read (not Linux)
   */
  static lockedBytes(read?: Reader): number | null {
    log.debug("Entering MemoryProtection.lockedBytes().");
    let text = '';
    try {
      text = (read || MemoryProtection.readText)(STATUS_FILE);
    } catch (e) {
      log.debug("Caught in MemoryProtection.lockedBytes(): " +
                ((e && e.message) || e));
      log.debug("Leaving MemoryProtection.lockedBytes(). Not readable.");
      return null;
    }
    const found = /^VmLck:\s*(\d+)\s*kB/m.exec(String(text));
    log.debug("Leaving MemoryProtection.lockedBytes().");
    return found ? Number(found[1]) * 1024 : null;
  }

  /**
   * The secure heap's state, one of three words, and the one every surface
   * draws: `off` (no arena: the process has none), `locked` (an arena, and
   * at least its size of this process's memory is locked) or `unlocked` (an
   * arena mlock refused — still guard-paged, left out of a core dump and
   * zeroed on free, but its pages may be swapped). A locked size that
   * cannot be read counts as `unlocked`: it is not shown to be locked. A
   * decision over its arguments.
   *
   * @param total - the arena's size, `secureHeapUsed().total`
   * @param locked - `lockedBytes()`
   * @returns `off`, `locked` or `unlocked`
   */
  static heapState(total: number, locked: number | null): string {
    log.debug("Entering MemoryProtection.heapState().");
    if (!(Number(total) > 0)) {
      log.debug("Leaving MemoryProtection.heapState(). Off.");
      return 'off';
    }
    const state = locked !== null && locked !== undefined &&
      Number(locked) >= Number(total) ? 'locked' : 'unlocked';
    log.debug("Leaving MemoryProtection.heapState(). " + state + ".");
    return state;
  }

  /**
   * Whether the front process should restart itself with RLIMIT_CORE 0: on
   * a system that reports its limits, with a soft limit that is not 0 and a
   * shell to set it.
   *
   * @param read - optional; reads a file, for tests
   * @returns true when the restart should set it
   */
  static coreLimitDue(read?: Reader): boolean {
    log.debug("Entering MemoryProtection.coreLimitDue().");
    const core = MemoryProtection.limit('Max core file size', read);
    const due = !!core && core.soft !== 0 && fs.existsSync(SHELL);
    log.debug("Leaving MemoryProtection.coreLimitDue(). " + due);
    return due;
  }

  /**
   * What `process.execve()` is handed to start `args` with RLIMIT_CORE 0:
   * `/bin/sh -c 'ulimit -c 0 && exec "$@"'`, which replaces itself with
   * node, so the pid and the arguments are unchanged.
   *
   * @param args - the program and its arguments, the program first
   * @returns `{ file, args }`
   */
  static throughCoreLimit(args: string[]): { file: string; args: string[] } {
    log.debug("Entering MemoryProtection.throughCoreLimit().");
    log.debug("Leaving MemoryProtection.throughCoreLimit().");
    return { file: SHELL,
             args: [SHELL, '-c', 'ulimit -c 0 && exec "$@"', 'sh']
               .concat(args) };
  }

  /**
   * What this process holds: the secure heap (asked for, in force, used)
   * and the core-dump and locked-memory limits. Never a key.
   *
   * @returns the status
   */
  static status(): any {
    log.debug("Entering MemoryProtection.status().");
    const heap = require('./crypto').secureHeapUsed();
    const core = MemoryProtection.limit('Max core file size');
    const memlock = MemoryProtection.limit('Max locked memory');
    const locked = MemoryProtection.lockedBytes();
    const wanted = MemoryProtection.wantedBytes();
    const out = {
      secureHeap: {
        configuredBytes: wanted,
        enabled: heap.total > 0,
        totalBytes: heap.total,
        minBytes: heap.min,
        usedBytes: heap.used,
        utilization: heap.utilization,
        // WHAT THE KERNEL SAYS IS LOCKED, not what the limit would allow:
        // mlock(2) needs RLIMIT_MEMLOCK at least the arena's size, and below
        // it the arena still has its guard pages, is still left out of a
        // core dump and still zeroed on free, but may be swapped.
        state: MemoryProtection.heapState(heap.total, locked),
        lockedBytes: locked,
        memlockBytes: memlock ? memlock.soft : null
      },
      coreDumps: {
        known: !!core,
        disabled: !!core && core.soft === 0,
        limitBytes: core ? core.soft : null
      }
    };
    log.debug("Leaving MemoryProtection.status().");
    return out;
  }

  /**
   * Says at start what this process has: the secure heap, its size and its
   * state — `locked`, or a warning (`STS-KEYS-0252`) when it is `unlocked`,
   * or (`STS-KEYS-0249`) where one was asked for and the platform gave none;
   * core dumps off, or a warning (`STS-KEYS-0251`). Never stops the start.
   *
   * @returns the status it reported
   */
  static announce(): any {
    log.debug("Entering MemoryProtection.announce().");
    let s: any = null;
    try {
      s = MemoryProtection.status();
    } catch (e) {
      log.debug("Caught in MemoryProtection.announce(): " +
                ((e && e.message) || e));
      log.debug("Leaving MemoryProtection.announce(). No status.");
      return null;
    }
    const h = s.secureHeap;
    if (h.state === 'locked') {
      log.info('memory_protection: OpenSSL\'s secure heap is locked in ' +
               'memory, ' + h.totalBytes + ' bytes (' + h.usedBytes +
               ' in use). Private keys OpenSSL parses are held there.');
    } else if (h.state === 'unlocked') {
      log.warn(errorCodes.tag('STS-KEYS-0252') + 'memory_protection: ' +
               'OpenSSL\'s secure heap is on but NOT locked in memory: ' +
               h.totalBytes + ' bytes, ' + (h.lockedBytes === null
                 ? 'no locked size readable'
                 : h.lockedBytes + ' bytes locked') + ', RLIMIT_MEMLOCK ' +
               (h.memlockBytes === null ? 'unlimited'
                                        : h.memlockBytes + ' bytes') +
               '. Its pages may be swapped; it still keeps private keys ' +
               'apart, guard-paged, out of a core dump and zeroed when ' +
               'freed. Raise the locked-memory limit to at least ' +
               h.totalBytes + ' bytes (`ulimits: memlock` in compose, ' +
               '`--ulimit memlock=` for docker run, the task ' +
               'definition\'s ulimits) or lower keys.secureHeapBytes.');
    } else if (h.configuredBytes) {
      log.warn(errorCodes.tag('STS-KEYS-0249') + 'memory_protection: a ' +
               'secure heap of ' + h.configuredBytes + ' bytes was asked ' +
               'for (keys.secureHeapBytes) and this process has none: it ' +
               'was not restarted with --secure-heap, or the platform ' +
               'could not provide one. Private keys are held on the ' +
               'ordinary heap; the service carries on.');
    } else {
      log.info('memory_protection: no secure heap (keys.secureHeapBytes ' +
               'is 0).');
    }
    if (s.coreDumps.disabled) {
      log.info('memory_protection: core dumps are off (RLIMIT_CORE 0).');
    } else if (s.coreDumps.known) {
      log.warn(errorCodes.tag('STS-KEYS-0251') + 'memory_protection: ' +
               'core dumps are NOT off (RLIMIT_CORE ' +
               (s.coreDumps.limitBytes === null ? 'unlimited'
                                                : s.coreDumps.limitBytes) +
               '): a crash would write this process\'s memory, keys ' +
               'included, to disk. Start the container with ' +
               '`ulimits: core: 0`, or leave /bin/sh in the image so the ' +
               'service can set it.');
    }
    log.debug("Leaving MemoryProtection.announce().");
    return s;
  }

  /**
   * One look at the secure heap's use: a warning (`STS-KEYS-0250`) the
   * first time it reaches 80 %, because a full arena refuses the next key
   * parse rather than falling back to the ordinary heap.
   *
   * @param heap - optional; `crypto.secureHeapUsed()`'s answer, for a test
   * @returns true when it is nearly full
   */
  static watch(heap?: any): boolean {
    log.debug("Entering MemoryProtection.watch().");
    const h = heap || require('./crypto').secureHeapUsed();
    const full = h.total > 0 && h.utilization >= NEARLY_FULL;
    if (full && !nearlyFullSaid) {
      nearlyFullSaid = true;
      log.warn(errorCodes.tag('STS-KEYS-0250') + 'memory_protection: ' +
               'OpenSSL\'s secure heap is ' +
               Math.round(h.utilization * 100) + ' % used (' + h.used +
               ' of ' + h.total + ' bytes). When it is full a private key ' +
               'will not parse and the signature that needed it fails: ' +
               'raise keys.secureHeapBytes and restart. Said once until it ' +
               'falls below 80 %.');
    } else if (!full) {
      nearlyFullSaid = false;
    }
    log.debug("Leaving MemoryProtection.watch(). " + full);
    return full;
  }

  /**
   * One run of `keys.memory-residency`: drops the data keys unused for
   * `keys.dataKeyIdleS`, seals again the certificate authority keys
   * unsealed and unused for `keys.caKeyIdleS` (#2361's follow-up), and
   * looks at the secure heap.
   *
   * @returns `{ dropped, caKeys, nearlyFull }`
   */
  static runJob(): { dropped: number; caKeys: number;
                     nearlyFull: boolean } {
    log.debug("Entering MemoryProtection.runJob().");
    const keystore = require('./keystore');
    const dropped = keystore.evictIdleDeks();
    const caKeys = keystore.evictIdleCaKeys();
    const nearlyFull = MemoryProtection.watch();
    log.debug("Leaving MemoryProtection.runJob(). " + dropped +
              " dropped, " + caKeys + " CA key(s) sealed again.");
    return { dropped: dropped, caKeys: caKeys, nearlyFull: nearlyFull };
  }

  /**
   * Registers `keys.memory-residency` with the scheduler, once: a
   * PER-PROCESS job, because the data keys and the secure heap it looks at
   * are this process's and no other's. Called by `protocol_stack.ts` in
   * every process that builds the stack.
   *
   * @param scheduler - the scheduler instance
   */
  static ensureJob(scheduler: any): void {
    log.debug("Entering MemoryProtection.ensureJob().");
    if (scheduler.job(JOB)) {
      log.debug("Leaving MemoryProtection.ensureJob(). Registered.");
      return;
    }
    scheduler.register({
      id: JOB,
      title: 'Key residency',
      describe: 'Drops from this process\'s memory every data encryption ' +
                'key unused for keys.dataKeyIdleS (each is unwrapped again ' +
                'at its next use), seals again every certificate ' +
                'authority key unsealed and unused for keys.caKeyIdleS, and ' +
                'warns once OpenSSL\'s secure heap is 80 % used (ASVS ' +
                '5.0.0 11.7.2).',
      owner: 'common/memory_protection.ts',
      kind: 'per-process',
      // The sooner of the two sweeps' cadences.
      everyMs: function (): number {
        const keystore = require('./keystore');
        return Math.min(keystore.dataKeySweepEveryMs(),
                        keystore.caKeySweepEveryMs());
      },
      run: function (): any {
        return MemoryProtection.runJob();
      }
    });
    log.debug("Leaving MemoryProtection.ensureJob().");
  }

  /**
   * Forgets the nearly-full warning; for tests.
   */
  static resetWatch(): void {
    log.debug("Entering MemoryProtection.resetWatch().");
    nearlyFullSaid = false;
    log.debug("Leaving MemoryProtection.resetWatch().");
  }
}

export = MemoryProtection;
