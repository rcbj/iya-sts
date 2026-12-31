// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: run.js
//
// ===========================================================================
// THE RUNNER. `npm test`.
//
// It DISCOVERS rather than holding a list, and that is the whole design. The
// argument against a second test suite in this repository (tests/CLAUDE.md,
// "Adding one") is that a second suite means a second place to forget — a list
// in a runner, a line in a Dockerfile, a paragraph in a map. So there is no
// list: a test here is any .js file in this directory that is not this file or
// `harness.js`, and adding one is dropping a file in. Nothing else to update,
// nothing to forget.
//
// A test module exports:
//
//   module.exports = {
//     name: 'config_realm_layer',      // what its log lines are named
//     describe: 'one line, printed before it runs',
//     run: function (t) { ... }        // t is a harness (see harness.js)
//   };
//
// `run` may be async. It asserts through `t.check()` / `t.equal()` and does NOT
// throw for an ordinary failure — a throw is reserved for a test that could not
// RUN, which is reported differently below because it means the run proved
// nothing rather than that the service is wrong.
//
// ---------------------------------------------------------------------------
// THE THREE ARGUMENTS, ADDED 2026-08-28, AND WHY THEY DO NOT BREAK THE RULE
// ABOVE.
//
//   node tests/run.js                     every test (what `npm test` runs)
//   node tests/run.js --only=crypto,ldif  the ones whose FILE NAME contains
//                                         one of those, comma-separated
//   node tests/run.js --list              name them and run nothing
//   node tests/run.js --help              this, in short
//
// `--only` is a FILTER over the discovered list rather than a list of its own,
// which is the distinction the design above turns on: there is still nothing
// to keep up to date, and a name that matches nothing is an ERROR rather than
// an empty pass — a typo in a filter must not read as "everything passed".
//
// It exists because `tests/tools/run-report.js` runs each file in a PROCESS OF
// ITS OWN, and this is how it names the one it wants. `npm test` passes no
// arguments and behaves exactly as it did.
// ===========================================================================

// Refused on a tree whose TypeScript is not compiled — see
// `common/compiled_tree.js`. The in-process suite runs in an image
// (`./docker-npm-test.sh`) since #50.
require('../common/compiled_tree').refuseUncompiledTree('npm test');
// THIS PROCESS AND THE ONES THE TESTS START CAN EXIT (#3562): a file that had
// passed used to be killed at its time limit now and then.
require('./tools/exit-cleanly').add(process.env);
// THE PWNED PASSWORDS SCREEN IS OFF FOR THE WHOLE IN-PROCESS RUN (#62 P6),
// before any module reads a setting: a test that drives a password door in
// product mode would otherwise send a real prefix to the internet, and a
// fixture password that happens to be breached would be refused. It is set
// here as an environment variable so that it is the layer under a test's own
// override — `tests/breached_passwords.js` turns it on, with the range API
// stubbed. Child processes the tests spawn inherit it.
process.env.STS_RISK_BREACH_CHECK = process.env.STS_RISK_BREACH_CHECK || 'off';
// AND THE DIRECTORY'S CEILING IS RAISED FOR IT (2026-09-27). Every file here
// runs in ONE process against one directory, and the entries they create stay
// there: by the time 372 files had run, `ldap.maxEntries` (2,000) was reached,
// and a later file's createUser() was refused — quietly, so a HOBA
// registration answered 404 for a person the test had just made and four
// XACML files could not store a policy. Each file of ./run-tests.sh runs in a
// process of its own and never meets it. The environment layer, so a test
// that sets the setting itself still wins.
process.env.LDAP_MAX_ENTRIES = process.env.LDAP_MAX_ENTRIES || '100000';
// AND THE REALM CAP IS RAISED FOR IT (#368). realms.maxCount ships at 10,
// counting the default realm, and this process runs every file against one
// registry whose realms stay until the file removes them. A file that creates
// past ten would be refused for the cap rather than for what it is testing.
// The environment layer, so a test that sets the setting itself still wins.
// env/test.js and env/docker-tests.js raise the same cap for the protocol
// suite; env/local.js, the image default, does not.
process.env.STS_REALMS_MAX_COUNT = process.env.STS_REALMS_MAX_COUNT ||
  '100000';
// AN APPLICATION'S ISSUED ASSERTION KEY STAYS ON THE ENTRY (#3486).
// Product no longer stores it. The files here issue a key and then read
// it back, so the suite keeps the sealed copy. A test that deletes the
// variable sees the default. A deployment leaves the setting off.
// A child that builds its own env drops every STS_ name.
// keepSuiteKeyWaivers() puts this one back unless that child named it.
process.env.STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY =
  process.env.STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY || 'true';
// PRODUCT REQUIRES SENDER-CONSTRAINED TOKENS, A PUSHED AUTHORIZATION
// REQUEST, authorization_details ONLY THROUGH THAT PUSH, AND PUBLIC-KEY
// CLIENT AUTHENTICATION (#3477, ASVS 5.0.0 10.3.5, 10.4.13 to 10.4.16).
// A file that sets global.mode to product would otherwise refuse the
// bearer tokens, front-channel codes and client secrets this suite is
// written against. The environment layer, under a test's own override.
// A child that builds its own env drops every STS_ name (one part must
// not inherit the last); keepSuiteOauthWaivers() puts these four back
// unless that child named them. A deployment leaves the four at the
// product default.
process.env.STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT =
  process.env.STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT || 'false';
process.env.STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS =
  process.env.STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS || 'false';
process.env.STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR =
  process.env.STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR || 'false';
process.env.STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION =
  process.env.STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION ||
  'false';

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');
const harness = require('./harness');

const log = bunyan.createLogger({ name: 'run',
                                  level: process.env.LOG_LEVEL || 'info' });

// The waiver above. A fresh child env omits it, and an omitted bool is
// the default, which is off: the child would then issue a key and find
// the entry empty. An explicit false is kept. A child with no env object
// inherits this process and is left alone.
const SUITE_KEY_WAIVERS = [
  'STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY'
];

function keepSuiteKeyWaivers(options) {
  log.debug('Entering keepSuiteKeyWaivers().');
  if (!options || !options.env) {
    log.debug('Leaving keepSuiteKeyWaivers(). No env of its own.');
    return;
  }
  // The debugger API child is an allow-list. A suite setting on it is
  // the leak tests/debugger_api_process.js exists to catch.
  if (options.env.DEBUGGER_LISTEN_SOCKET !== undefined) {
    log.debug('Leaving keepSuiteKeyWaivers(). Debugger allow-list.');
    return;
  }
  SUITE_KEY_WAIVERS.forEach(function (name) {
    if (options.env[name] === undefined &&
        process.env[name] !== undefined) {
      options.env[name] = process.env[name];
    }
  });
  log.debug('Leaving keepSuiteKeyWaivers().');
}

// The four waivers above. A fresh child env omits them, and an omitted
// derived bool follows the mode: product then requires a pushed request
// and a public-key client, which is what public_clients_product.js hit.
const SUITE_OAUTH_WAIVERS = [
  'STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT',
  'STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS',
  'STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR',
  'STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION'
];

function keepSuiteOauthWaivers(options) {
  log.debug('Entering keepSuiteOauthWaivers().');
  if (!options || !options.env) {
    log.debug('Leaving keepSuiteOauthWaivers(). No env of its own.');
    return;
  }
  // The debugger API child is an allow-list: PATH, HOME, LANG, TZ and the
  // contract. tests/debugger_api_process.js asserts nothing of this process
  // crossed. These four are suite settings, and putting them on that child
  // is the leak the assertion exists to catch.
  if (options.env.DEBUGGER_LISTEN_SOCKET !== undefined) {
    log.debug('Leaving keepSuiteOauthWaivers(). Debugger allow-list.');
    return;
  }
  SUITE_OAUTH_WAIVERS.forEach(function (name) {
    if (options.env[name] === undefined &&
        process.env[name] !== undefined) {
      options.env[name] = process.env[name];
    }
  });
  log.debug('Leaving keepSuiteOauthWaivers().');
}

// The options object of a child_process call, whichever argument it is.
// An args array and a callback are not it.
function optionsOfChild(args) {
  log.debug('Entering optionsOfChild().');
  let found = null;
  args.forEach(function (one) {
    if (found || !one || typeof one !== 'object' || Array.isArray(one)) {
      return;
    }
    found = one;
  });
  log.debug('Leaving optionsOfChild().');
  return found;
}

function patchChildProcess() {
  log.debug('Entering patchChildProcess().');
  const childProcess = require('child_process');
  ['spawn', 'spawnSync', 'fork', 'exec', 'execSync', 'execFile',
   'execFileSync'].forEach(function (name) {
    const original = childProcess[name];
    // No Entering/Leaving pair: one line per spawn would drown a suite
    // that forks a child per case, and the two functions it calls
    // already record the decision.
    const wrapped = function () {
      const args = Array.prototype.slice.call(arguments);
      keepSuiteKeyWaivers(optionsOfChild(args));
      keepSuiteOauthWaivers(optionsOfChild(args));
      return original.apply(this, args);
    };
    childProcess[name] = wrapped;
  });
  log.debug('Leaving patchChildProcess().');
}

// This file and the harness are not tests. Everything else here is — and
// `tools/` is a DIRECTORY, so the report generator and the coverage renderer
// that live there need no entry here and cannot go stale into one. That is why
// they are in a subdirectory rather than beside this file: `readdirSync` is not
// recursive and `/\.js$/` does not match a directory name, so the discovery
// rule below is untouched by tooling being added.
// `wallet_kit.js` (#38's follow-ups) is the five wallet sign-in tests' shared
// wallet and stack, required from their child processes. `scheduler_kit.js`
// (#49) is the simulated cluster the two scheduler tests drive.
// `webauthn_attestation_kit.js` (#105) is the software authenticator that
// attests in all eight formats for `webauthn_attestation.js`.
// `sync_query_kit.js` (#349) is the stand-in database the directory bridge's
// thread loads for `sync_query.js`. `piv_attestation_kit.js` (#1955 P2) is
// the software YubiKey that attests its PIV keys for `piv_attestation.js`.
// `agent_grant_kit.js` (#3028) is the realm, the platform and the assertions
// the `workload_grant*.js` tests, `identity_assertion_grant.js` and
// `identity_assertion_transaction.js` share. `dual_control_kit.js` (#3670)
// answers the two-person approval tests' one question as product does.
const NOT_A_TEST = ['run.js', 'harness.js', 'wallet_kit.js',
                    'scheduler_kit.js', 'webauthn_attestation_kit.js',
                    'sync_query_kit.js', 'piv_attestation_kit.js',
                    'agent_grant_kit.js',
                    'openpgp_attestation_kit.js', 'dual_control_kit.js'];

// `patterns` is the `--only` filter: a file is kept when its name contains any
// one of them. Empty means every file, which is what `npm test` asks for.
function testFiles(patterns) {
  log.debug('Entering testFiles(). patterns=' + JSON.stringify(patterns || []));
  const here = __dirname;
  let files = fs.readdirSync(here)
    .filter(function (f) { return /\.js$/.test(f); })
    .filter(function (f) { return NOT_A_TEST.indexOf(f) < 0; })
    .sort();
  if (patterns && patterns.length) {
    files = files.filter(function (f) {
      return patterns.some(function (p) { return f.indexOf(p) >= 0; });
    });
  }
  log.debug('Leaving testFiles(). ' + files.length + ' found.');
  return files;
}

// ---------------------------------------------------------------------------
// The arguments. Hand-parsed because this directory takes no dependency to run
// — see tests/CLAUDE.md — and three flags do not justify the first one.
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  log.debug('Entering parseArgs().');
  const opts = { only: [], list: false, help: false, unknown: [] };
  argv.forEach(function (a) {
    if (a === '--list') {
      opts.list = true;
    } else if (a === '--help' || a === '-h') {
      opts.help = true;
    } else if (a.indexOf('--only=') === 0) {
      a.slice('--only='.length).split(',').forEach(function (p) {
        if (p.trim()) {
          opts.only.push(p.trim());
        }
      });
    } else if (a.indexOf('-') === 0) {
      opts.unknown.push(a);
    } else {
      // A bare word is the same thing as --only=<word>, because that is what
      // everybody types first.
      opts.only.push(a);
    }
  });
  log.debug('Leaving parseArgs().');
  return opts;
}

const USAGE = [
  'Usage: node tests/run.js [--only=<substring>[,<substring>...]] [--list]',
  '',
  '  --only=  run only the test files whose name contains one of these.',
  '           A bare word means the same thing. A pattern matching nothing',
  '           is an error, not an empty pass.',
  '  --list   name the test files that would run, and run none of them.',
  '',
  '  LOG_LEVEL=debug in the environment turns up every line, including the',
  '  service modules the tests drive in process.'
].join('\n');

// ---------------------------------------------------------------------------
// One test file. Returns its harness, or null when the module could not be run
// at all — which the caller reports as a HARD failure rather than as an
// assertion failure, because a test that did not run has not passed.
// ---------------------------------------------------------------------------
// The file whose `run()` is being awaited, for `stalled()` below.
let running = null;

// ---------------------------------------------------------------------------
// A RUN THAT STOPPED WITHOUT FINISHING IS A FAILURE, NOT A PASS (#1059).
//
// Node exits with code 0 when its event loop has nothing left to wait on,
// and it does not care that `main()` is still suspended in an `await`. So a
// test whose promise can never settle, because what it waits on is an
// unref'd timer or a handle somebody else closed, ended the whole run with
// exit 0 and no summary line: the silent pass this directory exists to
// prevent. Seen with `SpiffeCa.awaitSpiffeIssuer()`'s unref'd poll, when an
// earlier file in the same process had made a Root.
//
// `beforeExit` fires exactly then, and never after `process.exit()`, so it is
// reached only when the loop drained under an unfinished run.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// EXIT ONLY ONCE STDOUT AND STDERR HAVE BEEN WRITTEN (#2381).
//
// Writes to a PIPE are asynchronous in node, and `process.exit()` does not
// wait for them: what was still queued is lost. A file or a terminal is
// written synchronously, which is why this never showed in a terminal or a
// redirect to a file. Under `./docker-npm-test.sh` and in CI the runner's
// stdout is a pipe, and `tests/xacml_alfa.js` logs two lines of over 100 KB
// apiece (a whole template's ALFA, as the `expected` and `got` of one
// equality): the pipe filled, the rest of the file's lines and the summary
// were still queued when the runner exited, and the run ended with no
// summary line and exit 0. CI's report then counted the 7 assertions that
// had made it through, of 92, and called the file passed.
//
// So every exit waits for an empty write to each stream to be called back:
// a Writable calls back its writes in order, so the empty one is called back
// only after everything written before it. A bound keeps a stream that never
// drains (a reader gone away) from holding the runner for ever.
// ---------------------------------------------------------------------------
const FLUSH_BOUND_MS = 30000;

// Set once an exit is under way, so `stalled()` — `beforeExit` — does not
// read the wait for the flush as a run that stopped.
let exiting = false;

function exitWhenFlushed(code) {
  log.debug('Entering exitWhenFlushed(). code=' + code);
  exiting = true;
  let left = 2;
  const done = function () {
    left -= 1;
    if (left === 0) {
      process.exit(code);
    }
  };
  const bound = setTimeout(function () {
    process.exit(code);
  }, FLUSH_BOUND_MS);
  if (typeof bound.unref === 'function') {
    bound.unref();
  }
  process.stdout.write('', done);
  process.stderr.write('', done);
  log.debug('Leaving exitWhenFlushed().');
}

function stalled() {
  log.debug('Entering stalled().');
  if (exiting) {
    log.debug('Leaving stalled(). Exiting already.');
    return;
  }
  log.error('THE RUN STOPPED WITHOUT FINISHING: the event loop drained while ' +
            (running ? running + ' was still running'
              : 'the runner was between files') +
            '. Something it awaited can never settle (an unref\'d timer, ' +
            'a closed handle). Nothing after it was checked.');
  log.debug('Leaving stalled().');
  exitWhenFlushed(1);
}

async function runOne(file) {
  log.debug('Entering runOne(). file=' + file);
  let mod;
  try {
    mod = require(path.join(__dirname, file));
  } catch (e) {
    // A require that throws is a broken test rather than a broken service, and
    // saying which is most of the value of catching it here.
    log.error('COULD NOT LOAD ' + file + ': ' + (e && e.stack ? e.stack : e));
    log.debug('Leaving runOne(). Load failed.');
    return null;
  }
  if (!mod || typeof mod.run !== 'function') {
    log.error(file + ' exports no run() function; see the header of run.js.');
    log.debug('Leaving runOne(). Not a test module.');
    return null;
  }
  log.info(mod.name || file + ' — ' + (mod.describe || ''));
  const t = harness.createHarness(mod.name || file.replace(/\.js$/, ''));
  running = file;
  try {
    await mod.run(t);
  } catch (e) {
    // Reserved for a test that could not finish. It is counted as a failure on
    // the harness so the exit code is right, and the stack is printed because
    // this is the case where the stack is the information.
    t.bad('the test itself threw', e && e.stack ? e.stack : String(e));
  }
  running = null;
  log.debug('Leaving runOne().');
  return t;
}

async function main() {
  log.debug('Entering main().');
  // Before any test file is loaded, so a spawn it captured at require
  // time is the wrapper. A second call would wrap the wrapper.
  patchChildProcess();
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(USAGE + '\n');
    log.debug('Leaving main(). Usage.');
    exitWhenFlushed(0);
    return;
  }
  if (opts.unknown.length) {
    // Named rather than ignored: a flag this runner does not know is most
    // often one the REPORT generator takes, and silently running the whole
    // suite instead of what was asked for is the wrong answer to that.
    process.stdout.write('Unknown option(s): ' + opts.unknown.join(' ') +
                         '\n' + USAGE + '\n');
    log.debug('Leaving main(). Unknown option.');
    exitWhenFlushed(2);
    return;
  }
  const files = testFiles(opts.only);
  if (!files.length) {
    // Not an error to have none, but it must not read as a pass: an empty
    // suite exiting 0 is the failure mode this whole directory is about. A
    // filter that matched nothing is the same failure with a likelier cause,
    // so it says which of the two happened.
    if (opts.only.length) {
      log.error('No test file matches ' + opts.only.join(', ') +
                '. Nothing was checked. `--list` names what there is.');
    } else {
      log.warn('No tests found in ' + __dirname + '. Nothing was checked.');
    }
    log.debug('Leaving main(). Empty.');
    exitWhenFlushed(1);
    return;
  }
  if (opts.list) {
    files.forEach(function (f) {
      process.stdout.write(f + '\n');
    });
    log.debug('Leaving main(). Listed.');
    exitWhenFlushed(0);
    return;
  }
  let passed = 0;
  const failures = [];
  const skipped = [];
  for (const file of files) {
    const t = await runOne(file);
    if (!t) {
      failures.push(file + ': did not run');
      continue;
    }
    passed += t.passed();
    failures.push.apply(failures, t.failures());
    skipped.push.apply(skipped, t.skipped().map(function (one) {
      return t.name + ': ' + one;
    }));
  }
  log.info('---------------------------------------------------------------');
  log.info(files.length + ' test file(s), ' + passed +
           ' assertion(s) passed, ' + failures.length + ' failed.');
  if (skipped.length) {
    log.warn(skipped.length + ' section(s) skipped: ' + skipped.join('; '));
  }
  if (failures.length) {
    failures.forEach(function (f) {
      log.error('FAILED: ' + f);
    });
    log.debug('Leaving main(). Failures.');
    exitWhenFlushed(1);
    return;
  }
  log.debug('Leaving main(). All passed.');
  exitWhenFlushed(0);
}

// Required by `tests/tools/run-report.js` for the discovery rule, which must
// have ONE implementation or the report and `npm test` can disagree about what
// the suite is. Requiring this file therefore must not run it.
module.exports = { testFiles: testFiles };

if (require.main === module) {
  process.on('beforeExit', stalled);
  main();
}
