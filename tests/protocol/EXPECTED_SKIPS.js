// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: EXPECTED_SKIPS.js
//
// ===========================================================================
// WHICH JOBS MAY SKIP IN WHICH KIND OF RUN (#3423).
//
// A skip is right when the run was never going to have what the job needs,
// and wrong when something that should have been there was not. The runner
// could not tell the two apart: both were a grey line and exit 0, so a job
// could stop running everywhere and no run went red. This file is what a run
// is held to. `tools/run-report.js` asks `judge()` once every job is done:
//
//   * a job that skipped and is not expected to here is a FAILURE;
//   * a job that is expected to skip here and RAN is a warning: take it off;
//   * a job the run left out (`--only=`, a lane, `--no-browser`) is not in
//     the results, so nothing is said about it.
//
// THE RUN SAYS WHICH KIND IT IS, in STS_TEST_RUN_KIND: `./run-tests.sh` the
// mode, `./run-coverage.sh` `coverage`, tests.yml's unit job `unit`, an AWS
// target `aws`. A run that names none (a bare run-report.js) has a stack
// nobody described, so its skips are printed and not judged.
//
// WHAT A SWITCH OF THE LAUNCHER DECIDES IS THE LAUNCHER'S TO SAY. Four things
// come up only in the modes an operator's variable names (`switchedBy`,
// below). The launcher lists the ones this run did NOT bring up in
// STS_TEST_RUN_LEFT_OUT, and that is the answer for them: left out, their
// jobs may skip; brought up, a job that skips anyway is red. The kinds below
// carry the launcher's DEFAULTS for them, which is what
// `tests/expected_skips.js` reads to hold that every job runs somewhere, and
// that file holds the two to one another.
//
// A JOB BEHIND AN OPT-IN SWITCH that is off (`optIn`, MANIFEST.js) is the
// switch's skip and is not judged here.
//
// WHAT A NEW JOB OWES: nothing, when it runs everywhere. One that declines in
// some kind of run is named there with the reason; one that carries a
// manifest flag a class below already reads is covered by the flag.
//
// The evidence for the modes is the run of 2026-12-24 on the branch of #3028
// and, for coverage, the nightly of the same day.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'expected_skips',
  level: process.env.LOG_LEVEL || 'info' });

// ---------------------------------------------------------------------------
// WHAT A KIND OF RUN CAN BE WITHOUT, and which manifest entries need it.
// `flag` is a key of the entry; `files` a pattern for jobs that find out for
// themselves; `switchedBy` the launcher variable that decides it.
// ---------------------------------------------------------------------------
const CLASSES = {
  conformance: { what: 'the OpenID conformance suite', flag: 'conformance',
                 switchedBy: 'STS_TEST_CONFORMANCE_MODES' },
  'saml-peers': { what: 'the SAML interoperability peers', flag: 'samlPeer',
                  switchedBy: 'STS_TEST_SAML_PEERS_MODES' },
  'agent-gateways': { what: 'the gateways of other projects',
                      flag: 'agentGateway',
                      switchedBy: 'STS_TEST_AGENT_GATEWAYS_MODES' },
  'pep-cluster': { what: 'the remote PEP cluster and its balancer',
                   files: /^sts_xacml_pep_proxy_cluster\.js$/,
                   switchedBy: 'STS_TEST_PEP_CLUSTER_MODES' },
  // Not a mode's: `./run-tests.sh` names it when STS_SCHEMATHESIS_SURFACES
  // narrows the fuzz mode, since a lane may then have no cell to run.
  'fuzz-surfaces': { what: 'a surface of this lane, by the run\'s own choice',
                     files: /^sts_schemathesis\.js$/,
                     switchedBy: 'STS_SCHEMATHESIS_SURFACES' },
  'client-lab': { what: 'the client lab (tests/client-lab/)',
                  flag: 'clientLab' },
  'remote-pep': { what: 'a remote PEP, or docker to start one',
                  flag: 'docker' },
  companion: { what: 'the companion, where the agents\' scenarios run',
               files: /^sts_agent_(e2e_\w+|audit|mcp)\.js$/ },
  cells: { what: 'a second cell', files: /^sts_cells_\w+\.js$/ },
  // Schemathesis and the credential mutation job (#2248) both need
  // this mode's product stack, and neither runs in another kind.
  fuzz: { what: 'the fuzz mode\'s own stack',
          files: /^sts_(schemathesis|credential_fuzz)\.js$/ }
};

const DEBUGGER_WHY = 'the embedded debugger is off in product mode';
const SVID_WHY = 'product mode does not serve the default realm\'s ' +
  'Workload API over TCP';

// ---------------------------------------------------------------------------
// THE KINDS. `without` names classes; `jobs` names a job and why it may skip.
// `judged: false` is a kind whose skips are printed only, with the reason.
// ---------------------------------------------------------------------------
const KINDS = {
  memory: {
    without: ['agent-gateways', 'cells', 'fuzz'],
    jobs: {
      sts_database_metrics: 'the memory mode has no database to report on'
    }
  },
  'single-node': {
    without: ['conformance', 'agent-gateways', 'cells', 'fuzz'],
    jobs: { sts_debugger_signin: DEBUGGER_WHY, sts_agent_svid: SVID_WHY,
            sts_kaif_exchange: SVID_WHY }
  },
  mariadb: {
    without: ['conformance', 'saml-peers', 'agent-gateways', 'cells', 'fuzz'],
    jobs: { sts_debugger_signin: DEBUGGER_WHY, sts_agent_svid: SVID_WHY,
            sts_kaif_exchange: SVID_WHY }
  },
  cluster: {
    without: ['conformance', 'saml-peers', 'agent-gateways', 'cells', 'fuzz'],
    jobs: {
      sts_debugger_signin: DEBUGGER_WHY,
      sts_agent_svid: SVID_WHY,
      sts_kaif_exchange: SVID_WHY,
      sts_agent_e2e_workload: 'the balancer forwards no Workload API port'
    }
  },
  cells: {
    without: ['conformance', 'saml-peers', 'agent-gateways', 'fuzz'],
    jobs: {
      sts_debugger_signin: DEBUGGER_WHY,
      sts_agent_svid: SVID_WHY,
      sts_kaif_exchange: SVID_WHY,
      sts_openpgp_card_mail: 'several cells may have no custom listener, ' +
        'so the Web Key Directory cannot be served by name'
    }
  },
  // Its own jobs only (modes.sh, stsModeJobFilter()), and those run.
  fuzz: { without: [], jobs: {} },
  coverage: {
    // One service started by the runner inside the tests container, with no
    // other container beside it; run-coverage.sh argues each absence.
    without: ['conformance', 'saml-peers', 'agent-gateways', 'pep-cluster',
              'client-lab', 'remote-pep', 'companion', 'cells', 'fuzz'],
    jobs: {
      sts_kerberos_samba: 'the KDC is on a port of its own, and Samba\'s ' +
        'raw tests dial 88 only',
      sts_persistence_postgres: 'no database beside the service',
      sts_attribute_sources: 'no database beside the service',
      sts_database_metrics: 'no database beside the service',
      sts_secret_store: 'no secret store beside the service',
      sts_email_verification: 'no mail catcher beside the service',
      sts_agent_approval_mail: 'no mail catcher beside the service'
    }
  },
  // In-process files, which decline nothing; a section one leaves out is
  // counted in the report (harness.js, skip()).
  unit: { without: [], jobs: {} },
  aws: {
    judged: false,
    why: 'what an AWS environment publishes is its own ' +
         '(STS_TEST_UNPUBLISHED, the databases, the listeners), so its ' +
         'skips are printed and read'
  }
};
// `cluster` on the portable statements, asked for by name.
KINDS['cluster-portable'] = KINDS.cluster;

// ---------------------------------------------------------------------------
// THE JOBS NO WORKFLOW RUNS, each with the reason and its ticket. Short on
// purpose: `tests/expected_skips.js` fails on a job that is in no run and not
// here, and on a row that has started to run. By manifest key, so a job that
// gets the key later is covered.
// ---------------------------------------------------------------------------
const IN_NO_WORKFLOW = [
  { key: 'agentGateway', ticket: 3424,
    why: 'no workflow brings the gateways up: rcbj decides on the cost' },
  { key: 'optIn', value: '444', ticket: 444,
    why: 'run only when a dispatch asks (with444)' }
];

// The entries of a class.
function inClass(name, entry) {
  log.debug('Entering inClass(). ' + name);
  const one = CLASSES[name];
  log.debug('Leaving inClass().');
  return one.flag ? !!entry[one.flag] : one.files.test(entry.file);
}

/**
 * Why a job may skip in a kind of run, or '' when it may not.
 *
 * @param {object} entry - its MANIFEST.js entry
 * @param {string} kind - a key of KINDS
 * @param {string[]|null} leftOut - the switched classes the launcher did not
 *   bring up, or null when no launcher said
 * @returns {string} the reason, or ''
 */
function expectedWhy(entry, kind, leftOut) {
  log.debug('Entering expectedWhy(). ' + entry.file);
  const here = KINDS[kind];
  const own = (here.jobs || {})[entry.file.replace(/\.js$/, '')];
  if (own) {
    log.debug('Leaving expectedWhy(). Named.');
    return own;
  }
  const missing = Object.keys(CLASSES).filter(function (name) {
    const listed = leftOut && CLASSES[name].switchedBy
      ? leftOut : here.without || [];
    return listed.indexOf(name) >= 0 && inClass(name, entry);
  });
  log.debug('Leaving expectedWhy().');
  return missing.length ? 'this run is without ' + CLASSES[missing[0]].what
    : '';
}

/**
 * Reads what a run says about itself.
 *
 * @param {object} env - STS_TEST_RUN_KIND and STS_TEST_RUN_LEFT_OUT
 * @returns {{kind: string, leftOut: (string[]|null), problem: string}}
 */
function runFrom(env) {
  log.debug('Entering runFrom().');
  const kind = String(env.STS_TEST_RUN_KIND || '').trim();
  const said = env.STS_TEST_RUN_LEFT_OUT;
  // `none` is a launcher that brought everything up; unset or empty is no
  // launcher, because compose cannot pass the difference between those two.
  const names = String(said || '').split(',').map(function (one) {
    return one.trim();
  }).filter(Boolean);
  const leftOut = names.length ? names.filter(function (one) {
    return one !== 'none';
  }) : null;
  let problem = '';
  if (kind && !KINDS[kind]) {
    problem = 'STS_TEST_RUN_KIND is \'' + kind + '\'; the kinds of run are ' +
      Object.keys(KINDS).join(', ');
  }
  (leftOut || []).forEach(function (one) {
    if (!CLASSES[one] || !CLASSES[one].switchedBy) {
      problem = 'STS_TEST_RUN_LEFT_OUT names \'' + one + '\', which no ' +
        'switch of the launcher decides';
    }
  });
  log.debug('Leaving runFrom().');
  return { kind: kind, leftOut: leftOut, problem: problem };
}

/**
 * Judges the skips of a finished run.
 *
 * @param {object[]} results - the runner's results: name, suite, status, and
 *   `switchedOff` on one an opt-in switch left out
 * @param {object[]} entries - MANIFEST.js's JOBS
 * @param {{kind: string, leftOut: (string[]|null)}} run - `runFrom()`'s
 * @returns {{judged: boolean, why: string, unexpected: object[],
 *   ran: object[]}} `unexpected` the results that may not skip here, `ran`
 *   `{ name, why }` of each job expected to skip that ran
 */
function judge(results, entries, run) {
  log.debug('Entering judge(). ' + run.kind);
  const out = { judged: false, why: '', unexpected: [], ran: [] };
  const here = KINDS[run.kind];
  if (!here || here.judged === false) {
    out.why = here ? here.why
      : 'no STS_TEST_RUN_KIND: this run did not say which kind it is';
    log.debug('Leaving judge(). Not judged.');
    return out;
  }
  out.judged = true;
  const byName = {};
  entries.forEach(function (entry) {
    byName[entry.file.replace(/\.js$/, '')] = entry;
  });
  results.forEach(function (one) {
    const entry = one.suite === 'protocol' ? byName[one.name] : null;
    const why = entry ? expectedWhy(entry, run.kind, run.leftOut) : '';
    if (one.status === 'skipped') {
      if (!one.switchedOff && !why) {
        out.unexpected.push(one);
      }
    } else if (why) {
      out.ran.push({ name: one.name, why: why });
    }
  });
  log.debug('Leaving judge(). ' + out.unexpected.length + ' unexpected.');
  return out;
}

module.exports = { CLASSES: CLASSES, KINDS: KINDS,
                   IN_NO_WORKFLOW: IN_NO_WORKFLOW, inClass: inClass,
                   expectedWhy: expectedWhy, runFrom: runFrom, judge: judge };
