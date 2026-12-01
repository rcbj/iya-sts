// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/xacml_policy_revisions_load.js
//
// ===========================================================================
// THE POLICY REVISION CACHE STAYS WARM UNDER SIGN-IN LOAD (#2376).
//
// The revision state (`xacml/xacml_store.ts`) is cached on the directory's
// clock for `ou=policies` (`ldap_server.js`'s `policyGeneration()`). A writer
// that names no DN moves every container's clock, and the credential writers
// a sign-in makes named none: every TOTP, password and recovery-code write
// sent the next pull back to re-reading and re-hashing every policy and
// asking the counter's high-water mark again. They name their entry now.
//
//   L1. a burst of sign-in writes — a password, a TOTP credential, recovery
//       codes, an HOTP credential, app passwords — between two polls leaves
//       the ou=policies clock where it was: no policy is digested, ou=policies
//       is not listed, and `cluster_counters.highest()` is not asked;
//   L2. the writes did land on the person's entry;
//   L3. a policy write still moves the clock: the next read digests every
//       policy, and the next settle asks the mark once and numbers it.
//
// IN A CHILD PROCESS with the real embedded directory (`ldap/ldap_server.js`
// seeds the default realm), so the clocks are the service's own.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'xacml_policy_revisions_load',
  level: process.env.LOG_LEVEL || 'info' });

// Runs in the child. Stringified, so it may use nothing from this file's
// scope; a `node -e` child is exempt from the Entering/Leaving rule.
function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const OUT = process.env.REV_OUT;
  const ROOT = process.env.REV_ROOT;
  const nodeFs = require('fs');
  (async function () {
    const store = require(ROOT + '/xacml/xacml_store');
    require(ROOT + '/ldap/ldap_server');
    const counters = require(ROOT + '/cluster/cluster_counters');
    const credentials = require(ROOT + '/common/credentials');
    const stsCrypto = require(ROOT + '/common/crypto');
    const directory = credentials.directoryInstalled();
    const policies = store.directoryInstalled();
    let highestCalls = 0;
    const realHighest = counters.highest;
    counters.highest = function (opts) {
      highestCalls += 1;
      return realHighest(opts);
    };
    let digests = 0;
    const XacmlStore = store.XacmlStore;
    const counted = new XacmlStore(Object.assign(XacmlStore.defaultDeps(), {
      sha256Hex: function (text) {
        digests += 1;
        return stsCrypto.digest('sha256', text, 'hex');
      }
    }));
    const first = await counted.settle();
    note(first.settled && first.revision >= 1,
         'L0. the seeded repository is numbered by the first settle',
         JSON.stringify(first));
    const policyCount = store.all().length;
    const clockBefore = policies.policyGeneration();
    digests = 0;
    highestCalls = 0;
    for (let i = 0; i < 25; i++) {
      directory.writePassword('alice', '{TEST}hash-' + i);
      directory.writeTotp('alice', JSON.stringify({ n: i }));
      directory.writeBackupCodes('alice', JSON.stringify({ n: i }));
      directory.writeHotp('alice', JSON.stringify({ n: i }));
      directory.writeAppPasswords('alice', JSON.stringify({ n: i }));
    }
    const polled = await counted.settle();
    counted.revision();
    note(policies.policyGeneration() === clockBefore && digests === 0 &&
         highestCalls === 0 && polled.settled &&
         polled.revision === first.revision,
         'L1. 125 sign-in writes between two polls move no ou=policies ' +
         'clock: no policy digested, no listing, no high-water read',
         JSON.stringify({ clock: [clockBefore,
                                  policies.policyGeneration()],
                          digests: digests, highest: highestCalls }));
    note(directory.readPassword('alice') === '{TEST}hash-24',
         'L2. the writes landed on the person\'s entry',
         String(directory.readPassword('alice')));
    const NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
    // Through the counted instance, so the read the write itself makes
    // (its reconcile) is the one counted.
    digests = 0;
    highestCalls = 0;
    const written = counted.write('load-probe', '<Policy xmlns="' + NS +
      '" PolicyId="urn:t:load-probe" Version="1.0" RuleCombiningAlgId="' +
      'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides' +
      '"><Target/><Rule RuleId="urn:t:load-probe:r" Effect="Permit"/>' +
      '</Policy>');
    const afterWrite = await counted.settle();
    note(written.ok && policies.policyGeneration() !== clockBefore &&
         digests >= policyCount + 1 && highestCalls === 1 &&
         afterWrite.settled && afterWrite.revision === first.revision + 1,
         'L3. a policy write still moves the clock: every policy digested ' +
         'again, the mark read once, and the change numbered',
         JSON.stringify({ digests: digests, policies: policyCount + 1,
                          highest: highestCalls, after: afterWrite }));
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
  }).then(function () {
    nodeFs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const root = path.join(__dirname, '..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-policy-rev-load-'));
  const out = path.join(dir, 'findings.json');
  try {
    const env = {};
    Object.keys(process.env).forEach(function (key) {
      if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
        env[key] = process.env[key];
      }
    });
    Object.assign(env, { REV_OUT: out, REV_ROOT: root, LOG_LEVEL: 'fatal',
                         STS_LOG_LEVEL: 'fatal' });
    const result = childProcess.spawnSync(process.execPath,
      ['-e', '(' + child.toString() + ')()'], {
        cwd: root, env: env, encoding: 'utf8', timeout: 120000,
        maxBuffer: 64 * 1024 * 1024 });
    let findings = null;
    try {
      findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      // The child died before writing a report; said below with its status.
      findings = null;
    }
    if (t.check(Array.isArray(findings),
                'the child process reported its findings',
                'status=' + result.status + ' ' +
                String(result.stderr || '').slice(-2000))) {
      findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      // A temporary directory left behind is not a failed assertion.
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xacml_policy_revisions_load',
  describe: 'the policy revision cache stays warm under sign-in load: a ' +
            'credential write names its entry, so ou=policies\' clock does ' +
            'not move and a poll digests nothing (#2376)',
  run: run
};
