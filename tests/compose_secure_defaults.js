// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/compose_secure_defaults.js
//
// ===========================================================================
// THE SHIPPED COMPOSE FILES' SECURITY DEFAULTS (#2403).
//
// A comparison of files, so in process. `docker-compose.yml` and
// `docker-compose-quick.yml` are what a user runs, and two of their values
// were weaker than the service's own defaults:
//
//   1. The remote PEP verifies the PDP: `PEP_TLS_INSECURE` is a
//      substitution defaulting to `false`, never the literal `true`, and
//      `PEP_TLS_CA` names the anchor `register-remote-pep.js --ca` writes.
//   2. The embedded debugger follows `debugger.enabled`'s own `auto` (off in
//      product, which both files run) rather than `on`.
//   3. The test stack, which is not shipped, is left as it was.
//   4. The AWS environments list the region's private DNS domain in
//      pki.revocationInternalHosts, where the callback task serves the CRLs
//      of its jobs at its private name.
//   5. The secret store's seeder prints no credential unless it is asked
//      (ASVS 5.0.0 13.3.1).
// ===========================================================================

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'compose_secure_defaults',
  level: process.env.LOG_LEVEL || 'info' });

function read(rel) {
  log.debug("Entering read(). " + rel);
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function run(t) {
  log.debug("Entering run().");
  const main = read('docker-compose.yml');
  const quick = read('docker-compose-quick.yml');
  const tests = read('docker-compose-run-tests.yml');
  t.check(/^\s+- PEP_TLS_INSECURE=\$\{XACML_PEP_TLS_INSECURE:-false\}$/m
            .test(main) && !/PEP_TLS_INSECURE=true/.test(main),
          '1: docker-compose.yml\'s PEP verifies the PDP by default');
  t.check(/^\s+- PEP_TLS_CA=\$\{XACML_PEP_TLS_CA:-\/certs\/service-ca\.pem\}$/m
            .test(main),
          '1: and reads its anchor where register-remote-pep.js writes it');
  t.check(/^\s+- STS_DEBUGGER_ENABLED=\$\{STS_DEBUGGER_ENABLED:-auto\}$/m
            .test(main),
          '2: docker-compose.yml leaves the debugger to auto');
  t.check(/^\s+STS_DEBUGGER_ENABLED: "\$\{STS_DEBUGGER_ENABLED:-auto\}"$/m
            .test(quick),
          '2: and so does docker-compose-quick.yml');
  t.check(!/STS_DEBUGGER_ENABLED:-on/.test(main + quick),
          '2: neither turns it on by default');
  t.check(/STS_BAO_PRINT_CREDENTIALS[=:]\s*"?\$\{STS_BAO_PRINT_CREDENTIALS:-(false)?\}/
            .test(main) &&
          /STS_BAO_PRINT_CREDENTIALS[=:]\s*"?\$\{STS_BAO_PRINT_CREDENTIALS:-(false)?\}/
            .test(quick),
          '5: neither has the seeder print the store\'s credentials');
  t.check(/PEP_TLS_INSECURE=true/.test(tests),
          '3: the test stack keeps its unverified PEP (a new Root each ' +
          'start in development)');
  const commentLines = main.split('\n').filter(function (line) {
    return /^\s*#/.test(line);
  });
  t.check(commentLines.length === 2,
          'docker-compose.yml still carries only its two SPDX lines',
          commentLines.join(' | '));
  // PASSED ONLY WHEN THE HOST SETS IT (#2510 follow-up): a value written
  // here, even `false`, is the environment, which is above an appconfig
  // file, so an operator's `auditExport.allowNone` in a mounted env/ file
  // was overridden without a word. Unset, the default (off) holds.
  t.check(/^\s+- AUDIT_EXPORT_ALLOW_NONE$/m.test(main) &&
          /^\s+AUDIT_EXPORT_ALLOW_NONE:\s*$/m.test(quick) &&
          !/AUDIT_EXPORT_ALLOW_NONE[=:]\s*"?\$?\{?[A-Z_]*:?-?true/
            .test(main + quick),
          '5: a shipped stack does not waive the audit export destination, ' +
          'and passes the waiver only when the host sets it');
  // THE LOCAL DATABASE AS THE TARGET (#2572) is the service's own default
  // (on); a shipped stack passes the variable only when the host sets it,
  // so neither file can turn it off, or on over an appconfig file.
  t.check(/^\s+- AUDIT_EXPORT_LOCAL_DATABASE$/m.test(main) &&
          /^\s+AUDIT_EXPORT_LOCAL_DATABASE:\s*$/m.test(quick),
          '5: a shipped stack passes auditExport.localDatabase only when ' +
          'the host sets it');
  t.check(/^\s+- AUDIT_EXPORT_ALLOW_NONE$/m.test(tests),
          '5: the test stack passes the waiver only when the launcher ' +
          'sets it');
  t.check(/STS_PKI_REVOCATION_INTERNAL_HOSTS=\$\{STS_PKI_REVOCATION_INTERNAL_HOSTS:-tests,xacml-pep,/
            .test(tests),
          '3: the test stack names its own CRL hosts for product mode');
  // 4. AND THE AWS ENVIRONMENTS, which run product: a node lists no
  // internal revocation host unless its environment says so, only the test
  // environments name the VPC's private DNS domain, the callback task serves
  // its jobs' CRLs at its private name, and the CRL host reads that first.
  const ecs = read('deploy/aws/environment/ecs.tf');
  const locals = read('deploy/aws/environment/locals.tf');
  const variables = read('deploy/aws/environment/variables.tf');
  const envDir = 'deploy/aws/environment/envs';
  const naming = require('fs').readdirSync(path.join(ROOT, envDir))
    .filter(function (name) {
      return /\.tfvars$/.test(name) &&
        /^revocation_internal_hosts\s*=/m.test(read(envDir + '/' + name));
    }).sort();
  const hostsVariable = (/variable "revocation_internal_hosts" \{[\s\S]*?\n\}\n/
    .exec(variables) || [''])[0];
  t.check(/^\s*default\s+= ""$/m.test(hostsVariable),
          '4: revocation_internal_hosts lists nothing by default',
          hostsVariable.slice(-60));
  t.check(naming.join() === 'ci.tfvars,testidp.tfvars,testidpna.tfvars' &&
          naming.every(function (name) {
            return /^revocation_internal_hosts\s*=\s*"vpc"$/m
              .test(read(envDir + '/' + name));
          }),
          '4: only the test environments name the VPC domain',
          naming.join());
  const task = read('deploy/aws/runner/run-in-task.sh');
  const crlHost = read('tests/protocol/test_crl_host.js');
  t.check(/^\s+STS_PKI_REVOCATION_INTERNAL_HOSTS = local\.revocation_internal_hosts$/m
            .test(ecs) &&
          /\.\$\{local\.region\}\.compute\.internal/.test(locals) &&
          /"\.ec2\.internal"/.test(locals),
          '4: the environment passes the list to every node, and "vpc" is ' +
          'the region\'s private DNS domain');
  t.check(/^export TEST_CRL_HOST="\$\{TASK_NAME:-\$\{GNAP_PUSH_HOST\}\}"$/m
            .test(task) && /PrivateDNSName/.test(task),
          '4: the callback task serves the jobs\' CRLs at its private name');
  t.check(/process\.env\.TEST_CRL_HOST \|\|\s+process\.env\.OUTBOUND_TEST_HOST/
            .test(crlHost),
          '4: and the CRL host reads that name first');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'compose_secure_defaults',
  describe: 'the shipped compose files verify the remote PEP\'s PDP and ' +
            'leave the debugger to auto (#2403)',
  run: run
};
