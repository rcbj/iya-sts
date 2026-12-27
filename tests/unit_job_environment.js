// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/unit_job_environment.js
//
// ===========================================================================
// A UNIT JOB DOES NOT INHERIT THE STACK'S DEPLOYMENT VARIABLES, AND THIS IS
// THE RECORD OF THE DAY IT DID.
//
// `tests/tools/modes.sh` defines the modes the suite runs in as blocks
// of `NAME=value` lines, and both launchers EXPORT them — they have to, since
// that is how the compose stack and a host-mode service are handed the mode.
// The runner's unit jobs are children of that same shell, so they inherited
// them, which was harmless for exactly as long as no mode set a variable a
// MODULE reads.
//
// On 2026-09-12 `dispatch` mode started setting `STS_KEYS_SOURCE=persisted` —
// the point of that mode's third axis, the OpenBao container — and EIGHT unit
// jobs went red in a run where the same eight passed in the other two modes:
// `pki`, `pki_hierarchy`, `pki_revocation`, `spiffe_pki` and
// `tls_trust_anchor` at `keystore.start()`'s refusal (*key material is
// configured to persist … and no persistence store is open*, which is correct
// and is product mode's own rule), and `backup_codes`, `encryption_report`
// and `rfc7523_person_issuer` further in, at the seal.
//
// **NOT ONE OF THE EIGHT FAILURES WAS ABOUT THE SERVICE**, which is what makes
// this worth a file of its own: the unit half asserts module contracts in a
// process with no store, no listener and no container, and how the service
// under the PROTOCOL jobs was deployed is not its configuration.
//
// WHAT IS ASSERTED IS THE SEAM AND NOT THE SYMPTOM. A test that set
// `STS_KEYS_SOURCE` and watched `pki.js` refuse would be a test of the
// refusal, which `tests/keystore.js` already owns. What can break again is the
// LIST: a mode grows a fourth variable, the scrub does not know about it, and
// the next unit job to read it fails for a reason three files away. So the
// list is read from `modes.sh` here as well, by an expression written
// independently of the runner's, and the two have to agree.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const runner = require('./tools/run-report');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'unit_job_environment',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const MODES_SH = path.join(__dirname, 'tools', 'modes.sh');
const RUN_REPORT = path.join(__dirname, 'tools', 'run-report.js');

// The heredoc lines of `stsModeEnv()`, read a second way: every `NAME=value`
// that is not the bash array at the top of the file, grouped by the mode whose
// block it is in. `case "$1" in` arms are what separate the blocks.
function modesFromTheShell() {
  log.debug("Entering modesFromTheShell().");
  const lines = fs.readFileSync(MODES_SH, 'utf8').split('\n');
  const byMode = {};
  let current = null;
  lines.forEach(function (line) {
    // `cluster` since 2026-09-14 (#46): a fourth block, asked for by name.
    // `single-node` since 2026-09-21 (#89): `product` and `dispatch`
    // merged, after `product` had replaced `postgres` that morning — a name
    // this list did not know made that arm's lines invisible, and the file
    // failed saying modes.sh defined three modes when it defined four.
    // `cells` since 2026-09-28 (#98): a fourth block, asked for by name
    // (`--modes=cells`) and not in STS_ALL_MODES.
    // `cluster-portable` since 2026-11-03 (#677): a fifth, by name only.
    // `mariadb` since 2026-11-03 (#677): a sixth, by name only.
    // `fuzz` since 2026-11-14, when it joined a bare run: it had been a
    // seventh block since #1299 that this list did not know, so its lines
    // were read by nothing — and it was one variable short
    // (STS_MARIADB_BUFFER_POOL), which nothing could see.
    const arm =
      /^\s{4}(memory|single-node|mariadb|cluster|cluster-portable|cells|fuzz)\)\s*$/
      .exec(line);
    if (arm) {
      current = arm[1];
      byMode[current] = [];
      return;
    }
    if (/^\s*;;\s*$/.test(line)) {
      current = null;
      return;
    }
    const set = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (current && set && set[2].charAt(0) !== '(') {
      byMode[current].push(set[1]);
    }
  });
  log.debug("Leaving modesFromTheShell().");
  return byMode;
}

function run(t) {
  log.debug("Entering run().");
  const byMode = modesFromTheShell();
  const modes = Object.keys(byMode);
  // Three since 2026-09-21 (memory, single-node, cluster); four before, and
  // seven since 2026-11-14 — the six a bare run runs and `cluster-portable`,
  // which is asked for by name — every one naming every variable.
  t.check(modes.length === 7,
          'modes.sh defines seven modes, each as a block of NAME=value lines',
          modes.join(', '));

  // ---------------------------------------------------------------------
  // A BARE RUN IS THE SIX (rcbj, 2026-11-14), in the order modes.sh argues
  // — cheapest first, fuzz last — and each is a block above, so none of
  // them can be in the list and undefined.
  // ---------------------------------------------------------------------
  const text = fs.readFileSync(MODES_SH, 'utf8');
  const declared = (/^STS_ALL_MODES=\(([^)]*)\)/m.exec(text) || ['', ''])[1]
    .split(/\s+/).filter(function (w) { return w; });
  t.equal(declared.join(' '),
          'memory single-node mariadb cluster cells fuzz',
          'STS_ALL_MODES is the six, in order, fuzz last');
  t.check(declared.every(function (m) { return modes.indexOf(m) >= 0; }),
          'and every one of them has a block of its own',
          declared.join(', '));
  t.check(declared.indexOf('cluster-portable') < 0,
          'and cluster-portable is still asked for by name only');

  // THE FUZZ MODE'S OWN JOB FILTER, and only fuzz's: the launcher hands it
  // to the runner for that mode alone, so the other five keep every job.
  const filters = /stsModeJobFilter\(\)\s*\{([\s\S]*?)\n\}/.exec(text);
  t.check(!!filters &&
          /fuzz\) echo "schemathesis,credential_fuzz" ;;/
            .test(filters[1]) &&
          /\*\)\s+echo "" ;;/.test(filters[1]) &&
          (filters[1].match(/\) echo "[^"]+"/g) || []).length === 1,
          'stsModeJobFilter() names schemathesis and credential_fuzz ' +
          'for fuzz, and nothing for any other mode',
          filters ? filters[1].trim() : 'no function');
  const launcher = fs.readFileSync(path.join(ROOT, 'run-tests.sh'), 'utf8');
  t.check(/MODE_FILTER="\$\(stsModeJobFilter "\$\{MODE\}"\)"/
            .test(launcher) &&
          /STS_TEST_ARGS=[^\n]*--mode-only=\$\{MODE_FILTER\}/.test(launcher),
          'and run-tests.sh hands it to the runner as --mode-only, in the ' +
          'mode\'s own environment');
  t.check(/if modeFilterLeavesNothing "\$\{MODE\}";[\s\S]{0,400}continue/
            .test(launcher),
          'and skips a mode whose filter and --only keep nothing, before ' +
          'its stack starts');
  // The runner keeps --mode-only apart from --only, which is what makes
  // the two an intersection rather than a longer --only.
  const parsed = runner.parseArgs(['--only=crypto,saml',
                                   '--mode-only=schemathesis']);
  t.equal(parsed.only.join(','), 'crypto,saml',
          'run-report.js reads --only as it did');
  t.equal(parsed.modeOnly.join(','), 'schemathesis',
          'and --mode-only into a list of its own');
  const apart = runner.parseArgs(['--not-only=sts_agent_']);
  t.check(apart.notOnly.join(',') === 'sts_agent_' && !apart.only.length &&
          !apart.unknown.length,
          'and --not-only, what a run leaves out, into another (#3028)');
  const reportSource = fs.readFileSync(RUN_REPORT, 'utf8');
  t.check(/testFiles\(opts\.only\)\.filter\(keptByMode\)/
            .test(reportSource) &&
          /return keptByMode\(j\.file\);/.test(reportSource),
          'and applies it to the in-process files and the protocol jobs both');

  // ---------------------------------------------------------------------
  // EVERY MODE NAMES EVERY VARIABLE, which is modes.sh's own stated rule and
  // was checked by nothing. A mode that leaves one out does not get "off" —
  // it gets whatever the previous mode in the same shell exported, or what
  // docker-compose.yml decides, and the run reports that a mode passed which
  // never ran in the configuration it names.
  // ---------------------------------------------------------------------
  const union = [];
  modes.forEach(function (mode) {
    byMode[mode].forEach(function (name) {
      if (union.indexOf(name) < 0) {
        union.push(name);
      }
    });
  });
  modes.forEach(function (mode) {
    const missing = union.filter(function (name) {
      return byMode[mode].indexOf(name) < 0;
    });
    t.check(missing.length === 0,
            'and ' + mode + ' names every variable any mode names — an ' +
            'unnamed one is inherited rather than off',
            missing.join(', ') || 'none missing');
  });

  // ---------------------------------------------------------------------
  // THE RUNNER READS THE SAME FILE AND HAS TO SEE THE SAME NAMES.
  // ---------------------------------------------------------------------
  const scrubbed = runner.stackDeploymentVariables();
  const notScrubbed = union.filter(function (name) {
    return scrubbed.indexOf(name) < 0;
  });
  t.check(notScrubbed.length === 0,
          'the runner takes every one of them off a unit job\'s environment',
          notScrubbed.join(', ') || union.join(', '));
  t.check(scrubbed.indexOf('STS_KEYS_SOURCE') >= 0,
          'including STS_KEYS_SOURCE, which is the one that cost eight jobs ' +
          '— a keystore turned on in a process that has no store to open');
  t.check(scrubbed.indexOf('STS_ALL_MODES') < 0,
          'and not STS_ALL_MODES, which is a bash array of the mode names ' +
          'and was never an environment variable at all');

  // ---------------------------------------------------------------------
  // AND THE UNIT BRANCH ACTUALLY DELETES THEM. Source-coupled on purpose:
  // the list being right is worth nothing if nothing applies it, and the
  // apply is three lines in a branch this file cannot call without running a
  // whole report.
  // ---------------------------------------------------------------------
  const source = fs.readFileSync(RUN_REPORT, 'utf8');
  const unitBranch = /job\.suite === 'unit'\)\s*\{([\s\S]*?)\n    \} else \{/
    .exec(source);
  t.check(!!unitBranch, 'run-report.js still has a unit branch to scrub in');
  if (unitBranch) {
    t.check(/STACK_ENV\.forEach\([\s\S]*?delete job\.env\[/.test(unitBranch[1]),
            'and it deletes every STACK_ENV name from the job\'s environment');
  }

  // ---------------------------------------------------------------------
  // THE UNIT HALF OWNS ITS OWN CONFIGURATION, which is what makes the scrub
  // safe rather than merely correct: every unit file that needs one of these
  // sets it itself. Asserted as a property of the files rather than trusted —
  // a file that READ one without setting it would be a file the scrub has
  // just changed the behaviour of.
  // ---------------------------------------------------------------------
  const offenders = [];
  fs.readdirSync(__dirname).filter(function (f) {
    return /\.js$/.test(f) && f !== 'run.js' && f !== path.basename(__filename);
  }).forEach(function (f) {
    const text = fs.readFileSync(path.join(__dirname, f), 'utf8');
    scrubbed.forEach(function (name) {
      const reads = new RegExp('process\\.env\\.' + name + '(?!\\s*=)');
      const writes = new RegExp('process\\.env\\.' + name + '\\s*=|' +
                                'delete process\\.env\\.' + name);
      if (reads.test(text) && !writes.test(text)) {
        offenders.push(f + ' reads ' + name);
      }
    });
  });
  t.check(offenders.length === 0,
          'and no unit file reads one of them without setting it first',
          offenders.join('; ') || 'none');

  t.check(fs.existsSync(path.join(ROOT, 'tests', 'tools', 'modes.sh')),
          'modes.sh is still the one place the modes are defined');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_job_environment',
  describe: 'a unit job runs in a process with no store, so it does not ' +
            'inherit the variables that say how the service stack was deployed',
  run: run
};
