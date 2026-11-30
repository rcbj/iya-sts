// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/xacml_policy_revisions.js
//
// ===========================================================================
// THE XACML POLICY REPOSITORY'S SERVER-ASSIGNED REVISIONS (#2352).
//
// rcbj, 2026-11-30: "Every policy document should have a version # attached
// to it. Make sure we're dealing with the most recent version of each." A
// revision the service assigns from a counter every process and node shares,
// recorded on each policy entry (`xacmlRevision`) and on `ou=policies`
// (`xacmlRepositoryRevision`). `xacml/xacml_store.ts` argues the design.
//
//   R1. THE BACKFILL: entries written before revisions are numbered by the
//       first settle, one revision for all of them, and the container
//       records it; a second settle numbers nothing.
//   R2. EVERY CHANGE BUMPS IT ONCE: an add; a rewrite that changes nothing
//       does not; a change of root (two writes in one turn) is one
//       revision on both entries; a disable; a DELETION raises the
//       repository's revision with no entry left carrying it.
//   R3. A CHANGE THROUGH ANY DOOR: an edit made under the store (an
//       ldapmodify, an LDIF restore) is numbered at the next settle.
//   R4. A RESTART WITH NO SHARED COUNTER (memory, ldif): the counter's map is
//       empty and the next revision is still above the directory's.
//   R5. CONCURRENT CHANGES: writes in separate turns, settled concurrently,
//       leave every entry numbered and the repository at the highest.
//   N1. `cluster_counters.next()`: fifty concurrent takes in memory are
//       1..50, once each; over a SHARED store double whose advance is the
//       driver's conditional upsert (two callers, random delays), forty
//       takes are forty distinct numbers, consecutive; `floor` is honoured.
//   N2. The counter and the claim are the global tier's (`tiers.js`).
//   P1. The pull scoped to an application carries each row's revision.
//   H1. The heartbeat's `policyRevision`: validated like the counters
//       (400 STS-XACML-0331); a PEP that reports the current revision with
//       the current token is current, one revision behind it is not, one
//       that clears it or never sent it is current by its token alone.
//
// IN A CHILD PROCESS (`xacml_pep_heartbeat_writes.js`'s arrangement): a
// stand-in directory is installed in both slots, once per process.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'xacml_policy_revisions',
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
  const NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
  const DENY = 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:' +
               'deny-overrides';
  const doc = function (id, effect) {
    return '<Policy xmlns="' + NS + '" PolicyId="' + id + '" Version="1.0" ' +
      'RuleCombiningAlgId="' + DENY + '"><Target/>' +
      '<Rule RuleId="' + id + ':r" Effect="' + (effect || 'Permit') +
      '"/></Policy>';
  };
  const lower = function (attributes) {
    const out = {};
    Object.keys(attributes || {}).forEach(function (key) {
      const value = attributes[key];
      out[key.toLowerCase()] = Array.isArray(value) ? value.slice(0)
                                                    : [String(value)];
    });
    return out;
  };
  (async function () {
    const store = require(ROOT + '/xacml/xacml_store');
    const counters = require(ROOT + '/cluster/cluster_counters');
    const claims = require(ROOT + '/cluster/cluster_claims');
    const tiers = require(ROOT + '/persistence/tiers');
    const registry = require(ROOT + '/xacml/xacml_pep_registry');

    // ou=policies, held here, with the container's own attributes.
    const entries = new Map();
    let container = { objectclass: ['top', 'organizationalUnit'],
                      ou: ['policies'] };
    store.setDirectory({
      allPolicies: function () {
        return Array.from(entries.entries()).map(function (pair) {
          return { name: pair[0], dn: 'cn=' + pair[0] + ',ou=policies',
                   attributes: pair[1] };
        });
      },
      writePolicy: function (name, attributes) {
        entries.set(name, lower(attributes));
        return true;
      },
      deletePolicy: function (name) {
        return entries.delete(name);
      },
      stampPolicy: function (name, extra) {
        if (!entries.has(name)) {
          return false;
        }
        entries.set(name, Object.assign({}, entries.get(name), lower(extra)));
        return true;
      },
      policyRepository: function () {
        return { dn: 'ou=policies', attributes: container };
      },
      stampPolicyRepository: function (extra) {
        container = Object.assign({}, container, lower(extra));
        return true;
      }
    });
    const revisionOf = function (name) {
      const row = store.read(name);
      return row ? row.revision : undefined;
    };
    const containerRevision = function () {
      return Number((container.xacmlrepositoryrevision || [0])[0]);
    };

    // -----------------------------------------------------------------
    // R1. THE BACKFILL.
    // -----------------------------------------------------------------
    // Written as a store before #2352 left them: no revision attributes.
    entries.set('a', lower({ objectClass: ['top', 'xacmlPolicy'],
      xacmlPolicyId: 'urn:t:a', xacmlPolicyDocument: doc('urn:t:a'),
      xacmlEnabled: 'TRUE', xacmlIsRoot: 'TRUE' }));
    entries.set('b', lower({ objectClass: ['top', 'xacmlPolicy'],
      xacmlPolicyId: 'urn:t:b', xacmlPolicyDocument: doc('urn:t:b'),
      xacmlEnabled: 'TRUE', xacmlIsRoot: 'FALSE' }));
    note(store.revision() === 0 && store.revisionState().pending,
         'R1. entries from before revisions carry none, and a reconcile has ' +
         'work to do', JSON.stringify(store.revisionState()));
    const first = await store.settleRevisions();
    note(first === 1 && revisionOf('a') === 1 && revisionOf('b') === 1 &&
         containerRevision() === 1,
         'R1. the first settle numbers every entry with ONE revision, 1, ' +
         'and the container records it',
         JSON.stringify({ first: first, a: revisionOf('a'),
                          b: revisionOf('b'), c: containerRevision() }));
    const again = await store.settleRevisions();
    note(again === 1 && !store.revisionState().pending,
         'R1. a second settle numbers nothing', String(again));

    // -----------------------------------------------------------------
    // R2. EVERY CHANGE BUMPS IT ONCE.
    // -----------------------------------------------------------------
    const added = store.write('c', doc('urn:t:c'));
    const afterAdd = await store.settleRevisions();
    note(added.ok && afterAdd === 2 && revisionOf('c') === 2 &&
         revisionOf('a') === 1 && revisionOf('b') === 1,
         'R2. an add is revision 2, on the added entry alone',
         JSON.stringify({ added: added, rev: afterAdd,
                          c: revisionOf('c'), a: revisionOf('a') }));
    store.write('c', doc('urn:t:c'));
    const afterSame = await store.settleRevisions();
    note(afterSame === 2 && revisionOf('c') === 2,
         'R2. a rewrite that changes nothing is no revision: the revision ' +
         'is carried forward with its digest', String(afterSame));
    // set-root's two writes, in one turn.
    store.write('a', doc('urn:t:a'), { isRoot: false });
    store.write('c', doc('urn:t:c'), { isRoot: true });
    const afterRoot = await store.settleRevisions();
    note(afterRoot === 3 && revisionOf('a') === 3 && revisionOf('c') === 3 &&
         revisionOf('b') === 1,
         'R2. a change of root, two writes in one turn, is ONE revision on ' +
         'both entries',
         JSON.stringify({ rev: afterRoot, a: revisionOf('a'),
                          c: revisionOf('c'), b: revisionOf('b') }));
    store.write('b', doc('urn:t:b'), { enabled: false });
    const afterDisable = await store.settleRevisions();
    note(afterDisable === 4 && revisionOf('b') === 4,
         'R2. a disable is a revision', String(afterDisable));
    store.remove('b');
    const afterDelete = await store.settleRevisions();
    const carried = store.all().map(function (row) {
      return row.revision;
    });
    note(afterDelete === 5 && containerRevision() === 5 &&
         carried.indexOf(5) < 0,
         'R2. a DELETION raises the repository revision, 5, though no ' +
         'entry is left to carry it',
         JSON.stringify({ rev: afterDelete, entries: carried }));

    // -----------------------------------------------------------------
    // R3. A CHANGE THROUGH ANY DOOR.
    // -----------------------------------------------------------------
    const held = entries.get('a');
    held.xacmlpolicydocument = [doc('urn:t:a', 'Deny')];
    note(store.revision() === 5 && store.revisionState().pending,
         'R3. an edit under the store (an ldapmodify) is seen as pending',
         JSON.stringify(store.revisionState()));
    const afterOob = await store.settleRevisions();
    note(afterOob === 6 && revisionOf('a') === 6,
         'R3. and numbered at the next settle', String(afterOob));

    // -----------------------------------------------------------------
    // R4. A RESTART WITH NO SHARED COUNTER.
    // -----------------------------------------------------------------
    counters.reset();
    claims.reset();
    store.write('c', doc('urn:t:c', 'Deny'), { isRoot: true });
    const afterRestart = await store.settleRevisions();
    note(afterRestart === 7 && revisionOf('c') === 7,
         'R4. with the counter\'s memory gone, the next revision is still ' +
         'above the directory\'s (7, never 1)', String(afterRestart));

    // -----------------------------------------------------------------
    // R5. CONCURRENT CHANGES.
    // -----------------------------------------------------------------
    const settled = await Promise.all([0, 1, 2, 3, 4].map(function (i) {
      return new Promise(function (resolve) {
        setImmediate(function () {
          store.write('n' + i, doc('urn:t:n' + i));
          resolve(store.settleRevisions());
        });
      });
    }));
    const numbered = store.all().filter(function (row) {
      return /^n/.test(row.name);
    }).map(function (row) {
      return row.revision;
    });
    const top = store.revision();
    note(numbered.length === 5 && numbered.every(function (one) {
      return typeof one === 'number' && one > 7 && one <= top;
    }) && !store.revisionState().pending && containerRevision() === top &&
         settled.every(function (one, i) {
           return i === 0 || one >= settled[i - 1];
         }),
         'R5. five writes in separate turns, settled concurrently: every ' +
         'entry numbered above 7, none above the repository\'s, and the ' +
         'settles resolve in order',
         JSON.stringify({ numbered: numbered, top: top, settled: settled }));

    // -----------------------------------------------------------------
    // N1. `cluster_counters.next()`.
    // -----------------------------------------------------------------
    const taken = await Promise.all(Array.from({ length: 50 }, function () {
      return counters.next({ scope: 'test.seq', key: 'k', realm: '' });
    }));
    const values = taken.map(function (one) {
      return one.value;
    }).sort(function (x, y) {
      return x - y;
    });
    note(taken.every(function (one) {
      return one.ok;
    }) && values.join(',') === Array.from({ length: 50 }, function (_, i) {
      return i + 1;
    }).join(','),
         'N1. fifty concurrent takes in memory are 1..50, once each',
         values.join(','));
    // A SHARED STORE: the driver's conditional upsert, one row, answered
    // after a random delay so the two callers' requests interleave.
    const rows = new Map();
    const shared = {
      claimOnce: function () {
        return Promise.resolve({ claimed: true });
      },
      advanceCounter: function (scope, realm, key, value) {
        return new Promise(function (resolve) {
          setTimeout(function () {
            const id = scope + ' ' + realm + ' ' + key;
            const now = rows.has(id) ? rows.get(id) : null;
            if (now === null || now < value) {
              rows.set(id, value);
              resolve({ advanced: true, highest: value });
            } else {
              resolve({ advanced: false, highest: now });
            }
          }, Math.floor(Math.random() * 5));
        });
      }
    };
    const persistence = require(ROOT + '/persistence/persistence');
    const realStore = persistence.clusterStore;
    persistence.clusterStore = function () {
      return shared;
    };
    try {
      const nodeA = Array.from({ length: 20 }, function () {
        return counters.next({ scope: 'test.shared', key: 'k', realm: '' });
      });
      const nodeB = Array.from({ length: 20 }, function () {
        return counters.next({ scope: 'test.shared', key: 'k', realm: '' });
      });
      const both = await Promise.all(nodeA.concat(nodeB));
      const got = both.map(function (one) {
        return one.value;
      }).sort(function (x, y) {
        return x - y;
      });
      note(both.every(function (one) {
        return one.ok;
      }) && got.join(',') === Array.from({ length: 40 }, function (_, i) {
        return i + 1;
      }).join(','),
           'N1. over a shared store, forty concurrent takes from two ' +
           'callers are forty distinct numbers, 1..40: never reused',
           got.join(','));
      const floored = await counters.next({ scope: 'test.floor', key: 'k',
                                            realm: '', floor: 100 });
      const behind = await counters.next({ scope: 'test.floor', key: 'k',
                                           realm: '', floor: 3 });
      note(floored.ok && floored.value === 101 && behind.ok &&
           behind.value === 102,
           'N1. a floor is honoured, and a lower floor than the stored ' +
           'value still takes the number above the stored one',
           JSON.stringify({ floored: floored, behind: behind }));
    } finally {
      persistence.clusterStore = realStore;
    }

    // -----------------------------------------------------------------
    // N2. THE GLOBAL TIER.
    // -----------------------------------------------------------------
    note(tiers.counterTierOf('xacml.policy-revision') === 'global' &&
         tiers.claimTierOf('xacml.policy-revision') === 'global' &&
         tiers.counterTierOf('authn.webauthn-sign-count') === 'cell',
         'N2. the revision\'s counter and claim are the global tier\'s; a ' +
         'credential\'s counter stays the cell\'s');

    // -----------------------------------------------------------------
    // P1. THE PULL SCOPED TO AN APPLICATION.
    // -----------------------------------------------------------------
    const PepRegistry = registry.PepRegistry;
    const scoped = new PepRegistry(Object.assign(PepRegistry.defaultDeps(), {
      enforcesFga: function () {
        return false;
      }
    })).boundPull('app-x');
    note(scoped.policies.length > 0 && scoped.policies.every(function (one) {
      return typeof one.revision === 'number' &&
        one.revision === revisionOf(one.name);
    }),
         'P1. every row of a scoped pull carries its own revision',
         JSON.stringify(scoped.policies.map(function (one) {
           return [one.name, one.revision];
         })));

    // -----------------------------------------------------------------
    // H1. THE HEARTBEAT'S policyRevision.
    // -----------------------------------------------------------------
    const bad = ['5', -1, 1.5, Math.pow(2, 53), {}];
    const good = [0, 7, null, undefined];
    note(bad.every(function (value) {
      return /policyRevision/.test(
        String(PepRegistry.reportProblem({ policyRevision: value })));
    }) && good.every(function (value) {
      return PepRegistry.reportProblem({ policyRevision: value }) === null;
    }),
         'H1. policyRevision is a non-negative safe integer or null; a ' +
         'string, a negative, a fraction, 2^53 or an object is a problem');
    const peps = new Map();
    registry.setDirectory({
      allPeps: function () {
        return Array.from(peps.entries()).map(function (pair) {
          return { name: pair[0], dn: 'cn=' + pair[0] + ',ou=peps',
                   attributes: pair[1] };
        });
      },
      writePep: function (name, attributes) {
        peps.set(name, lower(attributes));
        return true;
      },
      deletePep: function (name) {
        return peps.delete(name);
      },
      certificateIdentity: function () {
        return { dn: '', commonName: '', subject: '' };
      }
    });
    ['pep-1', 'pep-2'].forEach(function (name) {
      registry.register({ name: name, identity: 'cn=' + name,
        certificateSubject: 'CN=' + name, thumbprint: 't',
        authenticated: true, notifyUrl: 'https://' + name + '.example/n',
        bias: 'deny-biased', resource: 'r', version: 'v1' });
    });
    const now = store.revision();
    const token = registry.syncToken();
    const refused = registry.heartbeat('pep-1', { syncToken: token,
                                                  policyRevision: '7' });
    note(!refused.ok && refused.status === 400 &&
         /policyRevision/.test(refused.why),
         'H1. a heartbeat whose policyRevision is not an integer is 400 ' +
         '(STS-XACML-0331) and records nothing', JSON.stringify(refused));
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: now });
    const atCurrent = registry.read('pep-1');
    note(atCurrent.policyRevision === now && atCurrent.current === true,
         'H1. the current token and the current revision: current',
         JSON.stringify({ held: atCurrent.policyRevision, now: now }));
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: now - 1 });
    const behindRow = registry.read('pep-1');
    note(behindRow.policyRevision === now - 1 && behindRow.current === false,
         'H1. the current token and a revision behind the repository\'s: ' +
         'NOT current', JSON.stringify({ held: behindRow.policyRevision }));
    registry.heartbeat('pep-1', { syncToken: token });
    note(registry.read('pep-1').policyRevision === now - 1,
         'H1. a heartbeat with no policyRevision keeps the one held');
    registry.heartbeat('pep-1', { syncToken: token, policyRevision: null });
    const cleared = registry.read('pep-1');
    note(cleared.policyRevision === null && cleared.current === true,
         'H1. null clears it, and the PEP is current by its token alone');
    registry.heartbeat('pep-2', { syncToken: token });
    const old = registry.read('pep-2');
    note(old.policyRevision === null && old.current === true,
         'H1. a PEP that never reports a revision is current by its token ' +
         'alone, as before');
    registry.heartbeat('pep-2', { syncToken: 'stale', policyRevision: now });
    note(registry.read('pep-2').current === false,
         'H1. the revision never makes up for a token that is not current');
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-policy-rev-'));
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
  name: 'xacml_policy_revisions',
  describe: 'the XACML policy repository\'s server-assigned revisions: ' +
            'every change numbered once from a shared monotonic counter, ' +
            'the backfill, a deletion, an out-of-band edit, a restart, the ' +
            'scoped pull\'s rows and the heartbeat\'s policyRevision (#2352)',
  run: run
};
