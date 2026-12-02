// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/biscuit_native_sanitized.js
//
// ---------------------------------------------------------------------------
// THE BISCUIT ENGINE UNDER ADDRESSSANITIZER AND UBSAN, AND FUZZED (#2413).
//
// The engine parses tokens a client presents, so every byte is hostile. This
// file builds it a second time, as two standalone programs, with
// `-fsanitize=address,undefined -fno-sanitize-recover=all` and the same
// -Werror warnings the addon is built with, into a temporary directory it
// removes afterwards (the tests image only; nothing compiled reaches the
// host or the service image):
//
//   A. `test/bsc_cli.c`, driven over every official sample (inspect, and
//      rebuild where the sample verifies) — and, once the engine has an
//      authorizer, an authorization with the sample's own authorizer code.
//      Each run exits 0 with no sanitizer report, and answers what the
//      addon answers for the same input.
//   B. `fuzz/bsc_fuzz.c` with `fuzz/bsc_fuzz_driver.c`: random mutation of
//      the samples (AFL's havoc in miniature; libFuzzer's clang 14 crashes
//      before main() on the kernels this suite runs on, so the harness has
//      a driver of its own, and builds under libFuzzer unchanged) for
//      STS_BISCUIT_FUZZ_SECONDS (default 120), over the decoder, the text
//      door, and (from phase 2) the authorizer and the Datalog text parser,
//      seeded with the samples' tokens and their Datalog. It must end with no
//      sanitizer report; a crash leaves its input in the log, hex.
//
// LeakSanitizer is on where the container allows it (it needs ptrace on
// its own threads); where it cannot start, the runs are repeated without it
// and the log says so.
// ---------------------------------------------------------------------------

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'biscuit_native_sanitized',
  level: process.env.STS_LOG_LEVEL || 'info' });

const SRC = path.join(__dirname, '..', 'common', 'crypto_impl', 'biscuit');
const ADDON = process.env.STS_BISCUIT_ADDON || path.join(SRC, 'biscuit.node');
const SAMPLES = process.env.STS_BISCUIT_SAMPLES_DIR || '/opt/biscuit-samples';
const FUZZ_SECONDS = Number(process.env.STS_BISCUIT_FUZZ_SECONDS || 120);
const FLAGS = ['-O1', '-g', '-std=c11', '-Wall', '-Wextra', '-Werror',
               '-Wshadow', '-Wformat=2', '-fno-omit-frame-pointer',
               '-fsanitize=address,undefined',
               '-fno-sanitize-recover=all'];
const SANITIZER_REPORT = /ERROR: (?:AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: UndefinedBehaviorSanitizer/;

function engineSources() {
  log.debug("Entering engineSources().");
  const files = fs.readdirSync(SRC).filter(function (f) {
    return /\.c$/.test(f) && f !== 'bsc_napi.c';
  }).map(function (f) {
    return path.join(SRC, f);
  });
  log.debug("Leaving engineSources().");
  return files;
}

// The engine has an authorizer from phase 2 on; the CLI and the fuzzer
// reach it only then.
function hasWorld() {
  log.debug("Entering hasWorld().");
  const has = fs.existsSync(path.join(SRC, 'bsc_eval.c'));
  log.debug("Leaving hasWorld().");
  return has;
}

function compile(out, extra) {
  log.debug("Entering compile().");
  const defines = hasWorld() ? ['-DBSC_HAVE_WORLD', '-DBSC_CLI_AUTHORIZE']
                             : [];
  const r = childProcess.spawnSync('gcc', FLAGS.concat(defines,
    ['-o', out], engineSources(), extra, ['-lcrypto']),
    { encoding: 'utf8' });
  log.debug("Leaving compile().");
  return r;
}

let leaks = 1;

function sanitizedEnv() {
  log.debug("Entering sanitizedEnv().");
  const env = Object.assign({}, process.env, {
    ASAN_OPTIONS: 'detect_leaks=' + leaks + ':abort_on_error=0:' +
                  'allocator_may_return_null=1',
    UBSAN_OPTIONS: 'print_stacktrace=1:halt_on_error=1'
  });
  log.debug("Leaving sanitizedEnv().");
  return env;
}

function runSanitized(bin, args, timeout) {
  log.debug("Entering runSanitized().");
  let r = childProcess.spawnSync(bin, args, { encoding: 'utf8',
    env: sanitizedEnv(), timeout: timeout || 60000,
    maxBuffer: 16 * 1024 * 1024 });
  if (leaks && /LeakSanitizer has encountered a fatal error/.test(r.stderr ||
                                                                  '')) {
    log.info('LeakSanitizer cannot run in this container; continuing ' +
             'with AddressSanitizer and UBSan alone.');
    leaks = 0;
    r = childProcess.spawnSync(bin, args, { encoding: 'utf8',
      env: sanitizedEnv(), timeout: timeout || 60000,
      maxBuffer: 16 * 1024 * 1024 });
  }
  log.debug("Leaving runSanitized().");
  return r;
}

async function sectionA(t, dir, cli, B) {
  log.debug("Entering sectionA().");
  const S = JSON.parse(fs.readFileSync(path.join(SAMPLES, 'samples.json')));
  const key = S.root_public_key;
  let runs = 0;
  let clean = 0;
  for (const tc of S.testcases) {
    const text = fs.readFileSync(path.join(SAMPLES, tc.filename))
      .toString('base64url');
    const file = path.join(dir, tc.filename + '.b64');
    fs.writeFileSync(file, text);
    const commands = [['inspect', file, '0', key],
                      ['rebuild', file, '0', key,
                       '11'.repeat(32)]];
    if (hasWorld()) {
      for (const name of Object.keys(tc.validations)) {
        const code = path.join(dir, tc.filename + '.' + runs + '.dl');
        fs.writeFileSync(code, tc.validations[name].authorizer_code || '');
        commands.push(['authorize', file, '0', key, code]);
      }
    }
    for (const args of commands) {
      runs++;
      const r = runSanitized(cli, args);
      const report = SANITIZER_REPORT.test(r.stderr || '');
      if (r.status === 0 && !report) {
        clean++;
      } else {
        t.bad('A ' + tc.filename + ' ' + args[0] + ' runs clean under ' +
              'ASan and UBSan', (r.stderr || '').slice(0, 2000));
      }
      if (args[0] === 'inspect' && r.status === 0) {
        const mine = JSON.parse(r.stdout);
        const addon = JSON.parse(await B.inspect(text, 0,
                                                 Buffer.from(key, 'hex')));
        t.equal(JSON.stringify(mine), JSON.stringify(addon),
                'A ' + tc.filename + ' the sanitized build answers what ' +
                'the addon answers');
      }
    }
  }
  t.equal(clean, runs, 'A every sanitized run was clean (' + runs + ')');
  log.debug("Leaving sectionA().");
}

function sectionB(t, dir, fuzz) {
  log.debug("Entering sectionB().");
  const seeds = fs.readdirSync(SAMPLES).filter(function (f) {
    return /\.bc$/.test(f);
  }).map(function (f) {
    return path.join(SAMPLES, f);
  });
  // The Datalog text the samples are written in, and their authorizers,
  // as seeds for the text target.
  const S = JSON.parse(fs.readFileSync(path.join(SAMPLES, 'samples.json')));
  S.testcases.forEach(function (tc, i) {
    const texts = tc.token.map(function (b) {
      return b.code;
    }).concat(Object.keys(tc.validations).map(function (k) {
      return tc.validations[k].authorizer_code || '';
    }));
    texts.forEach(function (text, k) {
      const file = path.join(dir, 'seed-' + i + '-' + k + '.dl');
      fs.writeFileSync(file, text);
      seeds.push(file);
    });
  });
  const crash = path.join(dir, 'crash.bin');
  const seed = String(Date.now() % 1000000007);
  const r = runSanitized(fuzz, [String(FUZZ_SECONDS), seed, crash]
    .concat(seeds), (FUZZ_SECONDS + 120) * 1000);
  const m = /executions (\d+)/.exec(r.stdout || '');
  const report = SANITIZER_REPORT.test(r.stderr || '');
  if (r.status !== 0 || report) {
    const input = fs.existsSync(crash) ?
      fs.readFileSync(crash).toString('hex') : '(none)';
    t.bad('B the fuzzer ran ' + FUZZ_SECONDS + ' s with no sanitizer ' +
          'report (seed ' + seed + ')', (r.stderr || '').slice(0, 3000) +
          '\ninput: ' + input);
  } else {
    t.ok('B the fuzzer ran ' + FUZZ_SECONDS + ' s, ' + (m ? m[1] : '?') +
         ' executions, seed ' + seed + ', with no sanitizer report');
  }
  t.check(m && Number(m[1]) > 1000, 'B the fuzzer made over a thousand ' +
          'executions', r.stdout);
  log.info({ executions: m ? Number(m[1]) : 0, seconds: FUZZ_SECONDS,
             seed: seed, leaks: !!leaks }, 'biscuit fuzz run');
  log.debug("Leaving sectionB().");
}

async function run(t) {
  log.debug("Entering run().");
  if (!fs.existsSync(path.join(SAMPLES, 'samples.json'))) {
    t.bad('the Biscuit samples are in this image', SAMPLES);
    log.debug("Leaving run(). No samples.");
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'biscuit-sanitized-'));
  try {
    const cli = path.join(dir, 'bsc_cli');
    const fuzz = path.join(dir, 'bsc_fuzz');
    const c1 = compile(cli, [path.join(SRC, 'test', 'bsc_cli.c')]);
    t.check(c1.status === 0, 'the engine builds under ASan and UBSan with ' +
            '-Werror (the CLI)', c1.stderr);
    const c2 = compile(fuzz, ['-DBSC_FUZZ_DRIVER',
                              path.join(SRC, 'fuzz', 'bsc_fuzz.c'),
                              path.join(SRC, 'fuzz', 'bsc_fuzz_driver.c')]);
    t.check(c2.status === 0, 'the engine builds under ASan and UBSan with ' +
            '-Werror (the fuzzer)', c2.stderr);
    if (c1.status === 0) {
      await sectionA(t, dir, cli, require(ADDON));
    }
    if (c2.status === 0) {
      sectionB(t, dir, fuzz);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'biscuit_native_sanitized',
  describe: 'The native Biscuit engine under AddressSanitizer and UBSan, ' +
            'over the samples and fuzzed (#2413)',
  run: run
};
