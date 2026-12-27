// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: expected_skips.js
//
// ===========================================================================
// A SKIP NOBODY EXPECTS IS RED (#3423), and every job runs somewhere.
//
//   A. THE JUDGEMENT (`protocol/EXPECTED_SKIPS.js`, judge()): an unexpected
//      skip is found, an expected one is not, an expected one that ran is
//      named, a job the run left out is not mentioned, an opt-in switch's
//      skip is not judged, what the launcher left out decides over the
//      kind's default, and a run that names no kind is not judged.
//   B. THE RUNNER, whole, in a child: one real protocol job that needs an
//      optional container is skipped before any request is made. Red and
//      `failed` in the summary and the JUnit where the kind does not expect
//      it; green where it does; a kind that does not exist stops the run.
//   C. THE MANIFEST AND THE LIST AGREE: every named job exists, every flag a
//      class reads reaches the runner's job (`clientLab` did not, so its
//      skip was never taken), and no list names a job a class covers.
//   D. EVERY JOB RUNS in a kind of run a workflow starts, or is in
//      IN_NO_WORKFLOW with a ticket; a row there that has begun to run fails.
//   E. THE LAUNCHERS say which kind of run it is, and their defaults for the
//      optional containers are the kinds' own.
//   F. A SECTION LEFT OUT is counted: harness.skip(), the runner's parse, the
//      JUnit.
//   G. A JOB THAT RETURNS EARLY DECLINES: no protocol job logs that it is
//      skipped and then returns as if it had passed.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const runner = require('./tools/run-report');
const harness = require('./harness');
const manifest = require('./protocol/MANIFEST.js');
const expected = require('./protocol/EXPECTED_SKIPS.js');

const log = require('bunyan').createLogger({ name: 'expected_skips',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const RUN_REPORT = path.join(__dirname, 'tools', 'run-report.js');
// Skipped by the runner itself, before a request is made, with no address.
const PEER_JOB = 'sts_saml_interop_pysaml2';

function read(rel) {
  log.debug('Entering read(). ' + rel);
  log.debug('Leaving read().');
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function nameOf(entry) {
  log.debug('Entering nameOf().');
  log.debug('Leaving nameOf().');
  return entry.file.replace(/\.js$/, '');
}

function row(name, status, more) {
  log.debug('Entering row(). ' + name);
  log.debug('Leaving row().');
  return Object.assign({ suite: 'protocol', name: name, status: status,
                         why: status === 'skipped' ? 'no such thing' : '' },
                       more || {});
}

function names(list) {
  log.debug('Entering names().');
  log.debug('Leaving names().');
  return list.map(function (one) { return one.name; }).join(',');
}

function theJudgement(t) {
  log.debug('Entering theJudgement().');
  t.log.info('=== A. the judgement ===');
  const judge = function (results, kind, leftOut) {
    log.debug('Entering judge().');
    log.debug('Leaving judge().');
    return expected.judge(results, manifest.JOBS,
                          { kind: kind, leftOut: leftOut || null });
  };
  const mixed = judge([row('sts_dpop', 'skipped'),
                       row('sts_cells_map', 'skipped'),
                       row('sts_oauth2', 'passed')], 'memory');
  t.equal(names(mixed.unexpected), 'sts_dpop',
          'A1. a job no list names is an unexpected skip, and one the kind ' +
          'is without is not');
  const ran = judge([row('sts_cells_map', 'passed'),
                     row('sts_cells_ldap', 'failed')], 'memory');
  t.check(names(ran.ran) === 'sts_cells_map,sts_cells_ldap' &&
          ran.unexpected.length === 0,
          'A2. a job expected to skip that RAN is named, passed or failed, ' +
          'and is no unexpected skip', JSON.stringify(ran));
  const narrow = judge([row('sts_dpop', 'passed')], 'memory');
  t.check(!narrow.ran.length && !narrow.unexpected.length,
          'A3. a job the run\'s filter left out is not mentioned',
          JSON.stringify(narrow));
  const off = judge([row('sts_dpop', 'skipped', { switchedOff: '444' })],
                    'memory');
  t.equal(off.unexpected.length, 0,
          'A4. the skip of an opt-in switch is the switch\'s');
  t.equal(judge([row(PEER_JOB, 'skipped')], 'memory').unexpected.length, 1,
          'A5. no launcher said: the kind\'s default, where memory has the ' +
          'SAML peers');
  t.equal(judge([row(PEER_JOB, 'skipped')], 'memory', ['saml-peers'])
    .unexpected.length, 0,
          'A6. a launcher that left them out makes the skip expected');
  t.equal(judge([row(PEER_JOB, 'skipped')], 'mariadb', []).unexpected.length,
          1, 'A7. and one that brought them up, where the default is not to, ' +
          'makes it unexpected');
  t.equal(judge([row(PEER_JOB, 'passed')], 'mariadb', []).ran.length, 0,
          'A8. where they were brought up, the job that ran is no surprise');
  const none = judge([row('sts_dpop', 'skipped')], '');
  const aws = judge([row('sts_dpop', 'skipped')], 'aws');
  t.check(!none.judged && !none.unexpected.length && !!none.why &&
          !aws.judged && !!aws.why,
          'A9. a run that names no kind, and an AWS target, are not judged ' +
          'and say why', JSON.stringify([none, aws]));
  const readings = [
    expected.runFrom({}).problem === '',
    expected.runFrom({ STS_TEST_RUN_LEFT_OUT: '' }).leftOut === null,
    expected.runFrom({ STS_TEST_RUN_LEFT_OUT: 'none' }).leftOut.length === 0,
    /kinds of run/.test(expected.runFrom({ STS_TEST_RUN_KIND: 'x' }).problem),
    /no switch/.test(expected.runFrom({ STS_TEST_RUN_LEFT_OUT: 'cells' })
      .problem)];
  t.check(readings.every(Boolean),
          'A10. nothing said, `none`, an unknown kind and a class no switch ' +
          'decides are read as what they are', JSON.stringify(readings));
  log.debug('Leaving theJudgement().');
}

// run-report.js in a child, saying it is `kind`.
function runAs(kind, leftOut) {
  log.debug('Entering runAs(). ' + kind);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'expected-skips-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'warn',
    STS_TEST_RUN_KIND: kind, STS_TEST_RUN_LEFT_OUT: leftOut || '',
    // The runner starts no service: its one protocol job is skipped for want
    // of a peer (B6).
    STS_TEST_SERVICE_URL: '' });
  delete env.SAML_PEER_PYSAML2_URL;
  delete env.COVERAGE;
  delete env.NODE_V8_COVERAGE;
  const out = spawnSync(process.execPath, [RUN_REPORT, '--quiet',
    '--only=' + PEER_JOB + ',upgrade_script_release', '--report-dir=' + dir],
    { cwd: ROOT, env: env, encoding: 'utf8', timeout: 60000 });
  const answer = { code: out.status,
                   text: (out.stdout || '') + (out.stderr || ''),
                   job: null, xml: '',
                   served: false };
  const latest = path.join(dir, 'latest');
  if (fs.existsSync(path.join(latest, 'summary.json'))) {
    answer.job = JSON.parse(fs.readFileSync(path.join(latest, 'summary.json'),
                                            'utf8'))
      .jobs.filter(function (one) { return one.name === PEER_JOB; })[0];
    answer.xml = fs.readFileSync(path.join(latest, 'report.xml'), 'utf8');
    answer.served = fs.readdirSync(path.join(latest, 'logs'))
      .some(function (one) { return /service|peer\.log$/.test(one); });
  }
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving runAs(). ' + answer.code);
  return answer;
}

function theRunner(t) {
  log.debug('Entering theRunner().');
  t.log.info('=== B. the runner ===');
  const red = runAs('memory', 'none');
  t.check(red.code === 1 && red.job && red.job.status === 'failed' &&
          /EXPECTED_SKIPS/.test(red.job.failures.join(' ')) &&
          /<failure message="skipped, and a memory run/.test(red.xml) &&
          red.text.indexOf('FAILED: ' + PEER_JOB) >= 0,
          'B1. an unexpected skip fails the run, in the exit code, the ' +
          'summary and the JUnit', red.code + ' ' + JSON.stringify(red.job) +
          ' ' + red.text.slice(-600));
  const green = runAs('memory', 'saml-peers');
  t.check(green.code === 0 && green.job && green.job.status === 'skipped' &&
          green.text.indexOf('SKIPPED: ' + PEER_JOB) >= 0,
          'B2. an expected one does not, and is still printed',
          green.code + ' ' + JSON.stringify(green.job) + ' ' +
          green.text.slice(-600));
  const bare = runAs('');
  t.check(bare.code === 0 && /are not judged/.test(bare.text),
          'B3. a run that names no kind passes and says its skips are not ' +
          'judged', bare.code + ' ' + bare.text.slice(-600));
  const typo = runAs('memroy');
  t.check(typo.code === 2 && /STS_TEST_RUN_KIND is 'memroy'/.test(typo.text),
          'B4. a kind that does not exist stops the run',
          typo.code + ' ' + typo.text.slice(-300));
  const source = read('tests/tools/run-report.js');
  t.check(/'EXPECTED TO SKIP AND RAN: '/.test(source) &&
          /process\.exit\(failed\.length \|\| restartsFailed\.length \? 1/
            .test(source),
          'B5. an expected skip that ran is a warning and not part of the ' +
          'exit code');
  t.check(!red.served && !green.served && !bare.served &&
          !/service|listening/i.test((red.job || {}).why || ''),
          'B6. a run whose every protocol job is skipped starts no service ' +
          'and no test peer');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'expected-skips-ran-'));
  try {
    const job = { suite: 'protocol', name: 'x', file: 'x.js', ms: 1,
                  status: 'passed', failures: [], logName: '',
                  expectedToSkip: 'no such thing here',
                  assertions: [{ ok: true, what: 'A1' }] };
    const meta = { runId: 'x', host: 'h', node: 'n', wallMs: 0,
                   tree: { commit: 'c' }, commandLine: '' };
    runner.writeXml(dir, [job], meta);
    runner.writeHtml(dir, [job], meta);
    const xml = fs.readFileSync(path.join(dir, 'report.xml'), 'utf8');
    const html = fs.readFileSync(path.join(dir, 'report.html'), 'utf8');
    t.check(/name="EXPECTED TO SKIP AND RAN: no such thing here"\/>/
      .test(xml) && /tests="2" failures="0" skipped="0"/.test(xml) &&
            /<h2 class="skip">Expected to skip, and ran</.test(html) &&
            /expectedToSkipAndRan: skips\.ran/.test(source),
            'B7. it is in the JUnit, the HTML report and summary.json, and ' +
            'fails nothing', xml.slice(0, 700));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug('Leaving theRunner().');
}

function theList(t) {
  log.debug('Entering theList().');
  t.log.info('=== C. the manifest and the list ===');
  const files = manifest.JOBS.map(nameOf);
  const unknown = [];
  const twice = [];
  Object.keys(expected.KINDS).forEach(function (kind) {
    const here = expected.KINDS[kind];
    (here.without || []).forEach(function (one) {
      if (!expected.CLASSES[one]) {
        unknown.push(kind + ': class ' + one);
      }
    });
    Object.keys(here.jobs || {}).forEach(function (name) {
      const at = files.indexOf(name);
      if (at < 0) {
        unknown.push(kind + ': ' + name);
      } else if ((here.without || []).some(function (one) {
        return expected.inClass(one, manifest.JOBS[at]);
      })) {
        twice.push(kind + ': ' + name);
      }
    });
  });
  t.equal(unknown.join('; '), '', 'C1. every class and job a kind names ' +
          'exists');
  t.equal(twice.join('; '), '', 'C2. and no job is named where a class ' +
          'already covers it');
  const empty = Object.keys(expected.CLASSES).filter(function (one) {
    return !manifest.JOBS.some(function (entry) {
      return expected.inClass(one, entry);
    });
  });
  t.equal(empty.join(', '), '', 'C3. every class has a job');
  const jobs = {};
  runner.vendoredJobs({ browser: true }).forEach(function (job) {
    jobs[job.name] = job;
  });
  const lost = [];
  ['clientLab', 'testPeer', 'conformance', 'samlPeer', 'agentGateway',
   'docker', 'optIn'].forEach(function (flag) {
    manifest.JOBS.forEach(function (entry) {
      if (!!entry[flag] !== !!jobs[nameOf(entry)][flag]) {
        lost.push(nameOf(entry) + '.' + flag);
      }
    });
  });
  t.equal(lost.join(', '), '', 'C4. every flag the runner skips on reaches ' +
          'its job');
  log.debug('Leaving theList().');
}

// The kinds of run .github/workflows/tests.yml starts.
function kindsStarted() {
  log.debug('Entering kindsStarted().');
  const workflow = read('.github/workflows/tests.yml');
  const kinds = {};
  (workflow.match(/"mode":"[a-z-]+"/g) || []).forEach(function (one) {
    kinds[one.slice(8, -1)] = true;
  });
  if (/^\s+run: \.\/run-coverage\.sh /m.test(workflow)) {
    kinds.coverage = true;
  }
  log.debug('Leaving kindsStarted().');
  return Object.keys(kinds);
}

function everyJobRuns(t) {
  log.debug('Entering everyJobRuns().');
  t.log.info('=== D. every job runs somewhere ===');
  const kinds = kindsStarted();
  t.check(['memory', 'single-node', 'mariadb', 'cluster', 'cells', 'fuzz',
           'coverage'].every(function (one) {
    return kinds.indexOf(one) >= 0;
  }) && kinds.every(function (one) { return !!expected.KINDS[one]; }),
          'D1. the kinds tests.yml starts are read, and each has a list',
          kinds.join(', '));
  // Comma-separated: schemathesis and credential_fuzz (#2248).
  const inFuzz = /fuzz\) echo "([^"]+)"/.exec(
    read('tests/tools/modes.sh'))[1].split(',');
  const runs = function (entry) {
    log.debug('Entering runs(). ' + entry.file);
    const found = kinds.filter(function (kind) {
      const chosen = inFuzz.some(function (token) {
        return entry.file.indexOf(token) >= 0;
      });
      return (kind !== 'fuzz' || chosen) &&
        !expected.expectedWhy(entry, kind, null);
    });
    log.debug('Leaving runs().');
    return found;
  };
  const excused = function (entry) {
    log.debug('Entering excused().');
    log.debug('Leaving excused().');
    return expected.IN_NO_WORKFLOW.filter(function (one) {
      return one.value === undefined ? !!entry[one.key]
        : entry[one.key] === one.value;
    });
  };
  const nowhere = manifest.JOBS.filter(function (entry) {
    return !runs(entry).length && !excused(entry).length;
  }).map(nameOf);
  t.equal(nowhere.join(', '), '', 'D2. every job runs in a kind of run a ' +
          'workflow starts, or is in IN_NO_WORKFLOW');
  const rows = expected.IN_NO_WORKFLOW;
  t.check(rows.length > 0 && rows.every(function (one) {
    return one.ticket > 0 && one.why && manifest.JOBS.some(function (entry) {
      return excused(entry).indexOf(one) >= 0;
    });
  }), 'D3. every row there has a ticket, a reason and a job');
  // `optIn` is a switch the kinds do not carry, so it says nothing here.
  const begun = manifest.JOBS.filter(function (entry) {
    return excused(entry).some(function (one) {
      return one.key !== 'optIn';
    }) && runs(entry).length;
  }).map(nameOf);
  t.equal(begun.join(', '), '', 'D4. and none of them has begun to run');
  log.debug('Leaving everyJobRuns().');
}

function theLaunchers(t) {
  log.debug('Entering theLaunchers().');
  t.log.info('=== E. the launchers ===');
  const launcher = read('run-tests.sh');
  t.check(/MODE_ENV\+=\("STS_TEST_RUN_KIND=\$\{MODE\}"\n\s+"STS_TEST_RUN_LEFT_OUT=\$\{LEFT_OUT:-none\}"\)/
            .test(launcher),
          'E1. run-tests.sh names the mode and what its switches left out');
  const compose = read('docker-compose-run-tests.yml');
  t.check(/- STS_TEST_RUN_KIND=\$\{STS_TEST_RUN_KIND:-\}/.test(compose) &&
          /- STS_TEST_RUN_LEFT_OUT=\$\{STS_TEST_RUN_LEFT_OUT:-\}/
            .test(compose), 'E2. and the tests service is handed both');
  t.check(/-e STS_TEST_RUN_KIND=coverage/.test(read('run-coverage.sh')) &&
          /-e STS_TEST_RUN_KIND=unit/
            .test(read('.github/workflows/tests.yml')) &&
          /-e STS_TEST_RUN_KIND=aws/.test(read('deploy/aws/run-suite.sh')) &&
          /^STS_TEST_RUN_KIND=aws \\$/m
            .test(read('deploy/aws/runner/run-in-task.sh')),
          'E3. coverage, the unit job and both halves of an AWS run say so');
  const modes = Object.keys(expected.KINDS).filter(function (kind) {
    return ['coverage', 'unit', 'aws', 'cluster-portable', 'fuzz']
      .indexOf(kind) < 0;
  });
  const wrong = [];
  Object.keys(expected.CLASSES).forEach(function (name) {
    const by = expected.CLASSES[name].switchedBy;
    if (!by || !/_MODES$/.test(by)) {
      return;
    }
    const found = new RegExp('^' + by + '="\\$\\{' + by + ':?-([^}]*)\\}"', 'm')
      .exec(launcher);
    if (!found || launcher.indexOf('"' + name + '=${' + by + '}"') < 0) {
      wrong.push(name + ' is not read by run-tests.sh');
      return;
    }
    modes.forEach(function (mode) {
      const up = found[1].split(',').indexOf(mode) >= 0;
      if (up === (expected.KINDS[mode].without.indexOf(name) >= 0)) {
        wrong.push(mode + ': ' + name);
      }
    });
  });
  t.equal(wrong.join('; '), '', 'E4. what each kind is without, of what a ' +
          'switch decides, is the launcher\'s default');
  // A workflow that emptied a switch would leave a job in no run with the
  // lists still right, so what the workflow sets is held as well.
  const workflow = read('.github/workflows/tests.yml');
  const conformance = workflow.split(/^ {2}(?=[a-z][a-z-]*:$)/m)
    .filter(function (job) {
      return /STS_TEST_CONFORMANCE_MODES: memory/.test(job) &&
        /--conformance-only/.test(job);
    });
  const mode = workflow.split(/^ {2}(?=[a-z][a-z-]*:$)/m)
    .filter(function (job) { return /^mode:/.test(job); })[0] || '';
  t.check(conformance.length > 0 && mode &&
          !/STS_TEST_(SAML_PEERS|PEP_CLUSTER)_MODES:/.test(mode),
          'E5. tests.yml runs the conformance plans in jobs of their own, ' +
          'and its mode jobs leave the other switches at their defaults');
  log.debug('Leaving theLaunchers().');
}

function theSections(t) {
  log.debug('Entering theSections().');
  t.log.info('=== F. a section left out ===');
  const inner = harness.createHarness('expected_skips_inner');
  inner.log.level(100);
  inner.skip('Q', 'nothing here');
  t.check(inner.skipped().join() === 'Q — nothing here' &&
          inner.passed() === 0 && inner.failures().length === 0,
          'F1. harness.skip() is counted apart, neither passed nor failed');
  const line = JSON.stringify({ name: 'x', msg: '  [skip] Q — nothing here' });
  t.check(runner.sectionSkipOf(line) === 'Q — nothing here' &&
          runner.sectionSkipOf(JSON.stringify({ msg: '  ✓ no [skip] x' })) ===
            '' && runner.sectionSkipOf('[skip] not a record') === '' &&
          runner.assertionOf(line) === null,
          'F2. the runner reads that line, and only that one, and counts no ' +
          'assertion for it');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'expected-skips-xml-'));
  try {
    runner.writeXml(dir, [{ suite: 'unit', name: 'x', file: 'x.js', ms: 1,
      status: 'passed', failures: [], sectionsSkipped: ['Q — nothing here'],
      assertions: [{ ok: true, what: 'A1' }] }], { runId: 'x', wallMs: 0 });
    const xml = fs.readFileSync(path.join(dir, 'report.xml'), 'utf8');
    t.check(/<skipped message="Q — nothing here"\/>/.test(xml) &&
            /tests="2" failures="0" skipped="1"/.test(xml),
            'F3. and the JUnit has it as a skipped case beside the rest',
            xml.slice(0, 900));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug('Leaving theSections().');
}

function noQuietReturn(t) {
  log.debug('Entering noQuietReturn().');
  t.log.info('=== G. a job that returns early declines ===');
  const quiet = [];
  manifest.JOBS.forEach(function (entry) {
    const text = read('tests/protocol/' + entry.file);
    // The forms the jobs had used, at the front of a line of their own.
    if (/log\.(?:info|warn)\(\s*["'`](?:SKIPPED|Skipped:|No STS URL)/
      .test(text)) {
      quiet.push(entry.file);
    }
    if (/process\.exit\((?:42|SKIPPED)\)/.test(text)) {
      quiet.push(entry.file + ' (exits 42 with no marker)');
    }
  });
  t.equal(quiet.join(', '), '', 'G1. no job says it is skipped without ' +
          'declining through expectation.js');
  log.debug('Leaving noQuietReturn().');
}

async function run(t) {
  log.debug('Entering run().');
  theJudgement(t);
  theRunner(t);
  theList(t);
  everyJobRuns(t);
  theLaunchers(t);
  theSections(t);
  noQuietReturn(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'expected_skips',
  describe: 'a skip its kind of run does not expect fails the run, and ' +
            'every job runs in a kind of run a workflow starts (#3423)',
  run: run
};
