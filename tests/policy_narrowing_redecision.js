// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: policy_narrowing_redecision.js
//
// ===========================================================================
// A POLICY OR AN ATTRIBUTE THAT NARROWS WHAT IS GRANTED RE-DECIDES THE LIVE
// TOKENS IT GOVERNS (ASVS 5.0.0 8.3.2, #2321).
// `oauth-oidc/token_redecision.ts` argues the design. What is held here:
//
//   1. THE RE-DECISION over fake dependencies: the issuance question asked
//      as a PREVIEW with the device deferred, an access token on one kind
//      and a refresh token on two; only a decision to refuse revokes — an
//      Indeterminate, a hold and a realm being removed do not; the answer
//      memoised by question; the FGA policy asked as a dry run at
//      `refresh`, a `deny` revoking and a `failure` not; a dynamic role's
//      eligibility asked with the token's own acr and amr, only an
//      affirmative Deny (0319 with `Deny`) revoking — a NotApplicable, a
//      policy not in ou=policies (0314), not the role's own (0315), a fault
//      (0318) and a static role not; the issuance question asked with the
//      refresh grant's claims, `risk: null` and the session without its
//      device-bound binding; details too large to keep never decided here
//      (#2393: their next refresh decides them, whole), and their digest
//      part of the memo's question; no
//      door re-decision (`refusesNow` is gone); a policy
//      write classified — a role's eligibility policy to `r:<role>`, an
//      application's FGA policy to `ad:<type>` for each type it declares,
//      anything else to a realm-wide scan, nothing when off; a person's
//      write re-deciding only when an attribute a policy reads changed;
//      and the designators a policy reads, as the PIP resolves them.
//   2. THE JOB over fake dependencies: a policy write's units handed to
//      the job whole (nothing revoked in the write); a realm-wide scan
//      paged a page per slice with a cursor, claimed per page, holding
//      every page to the change's instant, one audit row with the records
//      tested; a page that cannot be read is STS-OAUTH-1029 and the row
//      waits; a page claimed by another node is left; a cursor moved under
//      a page is never written back; two nodes draining one scan revoke
//      each token once; at most SCAN_PAGES_PER_RUN pages a run, the next
//      run continuing from the cursor; three scan rows folded into ONE
//      walk; and two nodes with overlapping edits — two written before the
//      walk, one during it — walking the register exactly twice, every row
//      covered and audited once, none lost; two drainers on two copies of
//      the rows at the fold, only the one holding the first page's claim
//      writing `covers` (#2393); an attribute change revoking nothing audits
//      nothing.
//   3. THE SERVICE, in a child process on an ephemeral loopback port, with
//      `oauth2.revokeOnAuthorizationChange` on and the realm's issuance
//      policy overridden by one that reads `departmentNumber`:
//      a. a person's attribute written so the policy now refuses them:
//         their access token is inactive at once; another person's is not;
//         one audit row with the count;
//      b. the policy rewritten to refuse the client: nothing in the write,
//         a token presented at introspection still ACTIVE before the job
//         (no per-request re-decision), its refresh refused at once, both
//         revoked by the job's drain, one audit row saying how many
//         records it tested;
//      c. the setting off: an attribute change revokes nothing.
//
// **MUTATION RECORD** (each against the compiled tree, this file alone):
// the issuance re-decision never refusing turns 1d, 3a1, 3a2, 3a4, 3a5,
// 3b3 and 3b4 red; an Indeterminate revoking, 1d; every attribute change
// triggering, 1u; the scan's cursor written without comparing it, 2h; the
// claims-instant margin removed, 2d and 2e; `putEntry()` not noting a
// policy write, 3b1, 3b3 and 3b4; `noteAccountChange()` not noting an
// attribute write, 3a1, 3a4 and 3a5; any 0314/0315 revoking again (the
// old list), 1j-ii; the decision not asked to be Deny, 1j-iii; risk left
// to the live standing, 1b-ii; the session's binding handed over, 1b-ii;
// unknown details revoked blind (the #2387 behaviour), 1h-iii; the digest
// left out of the memo, 1h-iv; no page cap, 2k; no fold, 2l and 2m; the
// fold not gated on the first page's claim, 2n.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'policy_narrowing_redecision',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

// The instant every fake change is made at.
const AT = 7000000;

// ---------------------------------------------------------------------------
// 1. THE RE-DECISION, OVER FAKES.
// ---------------------------------------------------------------------------
function redecisionFakes(options) {
  log.debug("Entering redecisionFakes().");
  const o = options || {};
  const calls = { gate: [], fga: [], eligibility: [], revoked: [],
                  errors: [], started: [], scans: [], records: 0 };
  const stats = require('../common/admin_stats');
  const deps = {
    log: { debug: function () {}, info: function () {},
           error: function (message) {
             calls.errors.push(String(message));
           } },
    errorCodes: { tag: function (code) {
      return code + ' ';
    } },
    config: { value: function (key) {
      return key === 'roles.claimName' ? 'roles' : undefined;
    } },
    realms: {
      currentId: function () {
        return 'r832b';
      },
      run: function (realm, fn) {
        return fn();
      },
      keyed: function (fn) {
        const held = fn();
        return function () {
          return held;
        };
      }
    },
    stats: {
      tokenRecordOf: function (jti) {
        calls.records++;
        return (o.records || {})[jti] || null;
      },
      revoke: function (jti) {
        if (calls.revoked.indexOf(jti) >= 0) {
          return false;
        }
        calls.revoked.push(jti);
        return true;
      },
      tokenLive: function (record) {
        return !record.expired;
      },
      governedKey: stats.governedKey,
      personNameOf: stats.personNameOf
    },
    gate: {
      ISSUANCE: { ACCESS_TOKEN: 'issue-access-token',
                  REFRESH_TOKEN: 'issue-refresh-token' },
      check: function (request) {
        calls.gate.push(request);
        if (o.gateThrows) {
          throw new Error('the gate broke');
        }
        return (o.gate || function () {
          return { allowed: true, decision: 'Permit' };
        })(request);
      }
    },
    revocation: function () {
      return {
        enabled: function () {
          return o.enabled !== false;
        },
        redecisionStarted: function (notice) {
          calls.started.push(notice);
          return 0;
        },
        scanStarted: function (notice) {
          calls.scans.push(notice);
          return true;
        }
      };
    },
    authn: function () {
      return { sessionById: function (id) {
        return o.session && o.session.id === id ? o.session : null;
      } };
    },
    fgaEnforced: function (identifier) {
      return (o.enforcing || []).indexOf(identifier) >= 0;
    },
    details: function () {
      return {
        fineGrainedRefusal: function (details, facts) {
          calls.fga.push({ details: details, facts: facts });
          return o.fga ? o.fga(details, facts) : null;
        },
        declaredTypes: function () {
          return o.declared || {};
        }
      };
    },
    eligibility: function () {
      return o.noEligibility ? null : {
        resolve: function (name) {
          return (o.dynamic || []).indexOf(name) >= 0 ? { ok: true }
            : { ok: false, failure: 'static-role' };
        },
        decide: function (question) {
          calls.eligibility.push(question);
          return o.eligible ? o.eligible(question)
            : { eligible: true, code: '' };
        }
      };
    },
    policies: function () {
      return {
        directoryInstalled: function () {
          return { policyGeneration: function () {
            return o.generation || 1;
          } };
        },
        all: function () {
          return o.policies || [];
        }
      };
    }
  };
  log.debug("Leaving redecisionFakes().");
  return { deps: deps, calls: calls };
}

function record(fields) {
  log.debug("Entering record().");
  log.debug("Leaving record().");
  return Object.assign({ kind: 'access_token', client_id: 'web-app',
                         username: 'alice', sub: 'urn:uuid:a',
                         scope: 'openid read', grant: 'authorization_code',
                         jti: 'j1', revocable: true, claimsAt: AT - 1000 },
                       fields || {});
}

const SUBJECT_CAT =
  'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';

function redecision(t) {
  log.debug("Entering redecision().");
  t.log.info('=== 1. the re-decision, over fake dependencies ===');
  const mod = require('../oauth-oidc/token_redecision');
  const Cls = mod.TokenRedecision;

  // 1a-1c. The issuance question.
  let f = redecisionFakes();
  let lib = new Cls(f.deps);
  t.equal(lib.refusal(record()), '', '1a. a token the policy still ' +
          'grants is not refused');
  const asked = f.calls.gate[0] || {};
  t.check(asked.preview === true && asked.deviceDeferred === true &&
          asked.application === 'web-app' &&
          asked.kind === 'issue-access-token' &&
          asked.subject && asked.subject.kind === 'user' &&
          asked.subject.name === 'alice' &&
          asked.scopes.join(' ') === 'openid read' &&
          asked.grantType === 'authorization_code',
          '1b. asked as a PREVIEW (nothing audited per token), the device ' +
          'deferred, about the token\'s client, person, scope and grant',
          JSON.stringify(asked));
  f = redecisionFakes({ session: { id: 's1', risk: 'high',
    dbsc: { offeredAt: 1 } } });
  new Cls(f.deps).refusal(record({ sessionId: 's1' }));
  const withSession = f.calls.gate[0] || {};
  t.check(Object.prototype.hasOwnProperty.call(withSession, 'risk') &&
          withSession.risk === null && withSession.session &&
          withSession.session.id === 's1' && !withSession.session.dbsc &&
          withSession.claims && withSession.claims.sub === 'urn:uuid:a' &&
          withSession.claims.client_id === 'web-app' &&
          withSession.claims.scope === 'openid read' &&
          !withSession.claims.roles,
          '1b-ii. asked with `risk: null` (never the live standing), the ' +
          'session without its device-bound binding (pending to timed out ' +
          'is the clock), and the claims the refresh grant presents',
          JSON.stringify(withSession));
  f = redecisionFakes();
  lib = new Cls(f.deps);
  lib.refusal(record({ kind: 'refresh_token' }));
  lib.refusal(record({ grant: 'client_credentials', username: 'web-app' }));
  t.check(f.calls.gate.length === 3 &&
          f.calls.gate[0].kind === 'issue-refresh-token' &&
          f.calls.gate[1].kind === 'issue-access-token' &&
          f.calls.gate[2].subject.kind === 'application' &&
          f.calls.gate[2].subject.name === 'web-app',
          '1c. a refresh token is asked both kinds its next refresh asks; a ' +
          'client_credentials token is about the client',
          JSON.stringify(f.calls.gate.map(function (one) {
            return one.kind + ' ' + one.subject.kind;
          })));
  const answers = [
    [{ allowed: false, decision: 'Deny' }, 'issuance', 'a Deny'],
    [{ allowed: false, decision: 'NotApplicable' }, 'issuance',
     'a NotApplicable refused'],
    [{ allowed: false, decision: 'Indeterminate' }, '', 'an Indeterminate'],
    [{ allowed: false, decision: 'Deny', deferred: true }, '', 'a hold'],
    [{ allowed: false, decision: 'Deny', retiring: true }, '',
     'a realm being removed']
  ];
  answers.forEach(function (one) {
    const g = redecisionFakes({ gate: function () {
      return one[0];
    } });
    t.equal(new Cls(g.deps).refusal(record()), one[1],
            '1d. ' + one[2] + (one[1] ? ' revokes' : ' does not revoke'));
  });
  f = redecisionFakes({ gate: function () {
    return { allowed: false, decision: 'Deny' };
  } });
  lib = new Cls(f.deps);
  const memo = new Map();
  lib.refusal(record({ jti: 'a' }), memo);
  lib.refusal(record({ jti: 'b' }), memo);
  lib.refusal(record({ jti: 'c', client_id: 'other' }), memo);
  t.equal(f.calls.gate.length, 2, '1e. MEMOISED: two tokens asking one ' +
          'question are decided once, a third asking another twice');
  t.equal(new Cls(redecisionFakes().deps).refusal(
    record({ kind: 'gnap_access_token' })), '',
          '1f. a GNAP token is not decided here');
  t.equal(new Cls(redecisionFakes().deps).refusal(
    record({ kind: 'id_token' })), '', '1f-ii. nor an ID Token');

  // 1g-1h. FGA.
  const details = [{ type: 'payment', amount: 5 }];
  f = redecisionFakes({ fga: function () {
    return { outcome: 'deny' };
  } });
  t.equal(new Cls(f.deps).refusal(record({ authorizationDetails: details })),
          'fga', '1g. an FGA deny revokes');
  const fga = f.calls.fga[0] || {};
  t.check(fga.facts && fga.facts.stage === 'refresh' &&
          fga.facts.dryRun === true && fga.facts.clientId === 'web-app' &&
          fga.facts.subject && fga.facts.subject.id === 'alice',
          '1g-ii. asked at the stage its next refresh asks, as a DRY RUN ' +
          '(no fga.decision row per token)', JSON.stringify(fga.facts));
  f = redecisionFakes({ fga: function () {
    return { outcome: 'failure' };
  } });
  t.equal(new Cls(f.deps).refusal(record({ authorizationDetails: details })),
          '', '1h. an FGA failure (a fault) does not revoke');
  f = redecisionFakes({ fga: function () {
    return { outcome: 'deny' };
  } });
  t.check(new Cls(f.deps).refusal(record()) === '' && !f.calls.fga.length,
          '1h-ii. a token keeping no details asks no FGA policy');
  f = redecisionFakes({ declared: { payment: { identifier: 'bank' },
                                    other: { identifier: 'shop' } },
                        enforcing: ['bank'] });
  f = redecisionFakes({ declared: { payment: { identifier: 'bank' } },
                        fga: function () {
                          return { outcome: 'deny' };
                        } });
  t.check(new Cls(f.deps).refusal(record({ detailsUnknown: true,
    detailTypes: ['payment'], detailsDigest: 'd1' })) === '' &&
          !f.calls.fga.length,
          '1h-iii. DETAILS TOO LARGE TO KEEP are not decided here, even of ' +
          'an enforcing application\'s type under a denying policy: their ' +
          'next refresh decides them whole (#2393)');
  f = redecisionFakes({ gate: function () {
    return { allowed: true, decision: 'Permit' };
  } });
  lib = new Cls(f.deps);
  const memo2 = new Map();
  lib.refusal(record({ jti: 'u1', detailsUnknown: true,
                       detailsDigest: 'd1' }), memo2);
  lib.refusal(record({ jti: 'u2', detailsUnknown: true,
                       detailsDigest: 'd2' }), memo2);
  lib.refusal(record({ jti: 'u3', detailsUnknown: true,
                       detailsDigest: 'd1' }), memo2);
  t.equal(f.calls.gate.length, 2,
          '1h-iv. the details\' digest is part of the question: two large ' +
          'grants are two questions, one grant twice is one');

  // 1i-1k. Eligibility.
  f = redecisionFakes({ dynamic: ['approver'], eligible: function () {
    return { eligible: false, code: 'STS-XACML-0319', decision: 'Deny' };
  } });
  t.equal(new Cls(f.deps).refusal(record({ roles: ['approver'],
                                           acr: 'mfa', amr: ['pwd', 'otp'] })),
          'eligibility', '1i. a dynamic role whose policy now DENIES the ' +
          'person revokes');
  const e = f.calls.eligibility[0] || {};
  t.check(e.stage === 'issue' && e.acr === 'mfa' && e.amr.join() ===
          'pwd,otp' && e.username === 'alice' && e.application === 'web-app',
          '1i-ii. asked at `issue` with the token\'s own acr and amr',
          JSON.stringify(e));
  f = redecisionFakes({ dynamic: ['approver'], eligible: function () {
    return { eligible: false, code: 'STS-XACML-0318' };
  } });
  t.equal(new Cls(f.deps).refusal(record({ roles: ['approver'] })), '',
          '1j. an eligibility fault does not revoke');
  [['STS-XACML-0314', 'a policy not in ou=policies (deleted and re-added, ' +
    'or a lagging or cold directory copy)'],
   ['STS-XACML-0315', 'a policy that is not the role\'s own']]
    .forEach(function (one) {
      const g = redecisionFakes({ dynamic: ['approver'],
                                  eligible: function () {
                                    return { eligible: false, code: one[0] };
                                  } });
      t.equal(new Cls(g.deps).refusal(record({ roles: ['approver'] })), '',
              '1j-ii. ' + one[0] + ', ' + one[1] + ': cannot decide, so ' +
              'nothing is revoked');
    });
  f = redecisionFakes({ dynamic: ['approver'], eligible: function () {
    return { eligible: false, code: 'STS-XACML-0319',
             decision: 'NotApplicable' };
  } });
  t.equal(new Cls(f.deps).refusal(record({ roles: ['approver'] })), '',
          '1j-iii. a NotApplicable is not an affirmative Deny: nothing ' +
          'revoked');
  f = redecisionFakes({ dynamic: [], eligible: function () {
    return { eligible: false, code: 'STS-XACML-0319' };
  } });
  t.check(new Cls(f.deps).refusal(record({ roles: ['staff'] })) === '' &&
          !f.calls.eligibility.length,
          '1k. a static role is not asked about');

  // 1l. No door re-decides (the owner's decision on #2387).
  t.check(mod.refusesNow === undefined &&
          typeof Cls.prototype.refusesNow === 'undefined',
          '1l. NO PER-REQUEST RE-DECISION: the module offers no door call');

  // 1p-1s. A policy write.
  f = redecisionFakes();
  lib = new Cls(f.deps);
  t.check(lib.policyChanged({ dn: 'cn=e', role: 'Approver' }) === 'index' &&
          f.calls.started[0] && f.calls.started[0].deferAll === true &&
          f.calls.started[0].units[0].index.join() === 'r:approver' &&
          f.calls.started[0].units[0].redecide === true,
          '1p. a role\'s eligibility policy: the tokens under r:<role>, ' +
          'handed to the job whole', JSON.stringify(f.calls.started[0]));
  f = redecisionFakes({ declared: {
    payment: { identifier: 'bank' }, transfer: { identifier: 'bank' },
    other: { identifier: 'shop' } } });
  lib = new Cls(f.deps);
  t.check(lib.policyChanged({ dn: 'cn=f', application: 'bank' }) ===
            'index' &&
          f.calls.started[0].units[0].index.slice().sort().join() ===
            'ad:payment,ad:transfer',
          '1q. an application\'s FGA policy: the tokens under ad:<type> for ' +
          'each type it declares, and none of another\'s',
          JSON.stringify(f.calls.started[0] && f.calls.started[0].units));
  f = redecisionFakes();
  lib = new Cls(f.deps);
  t.check(lib.policyChanged({ dn: 'cn=role-issuance', name: 'role-issuance' })
            === 'realm' && f.calls.scans.length === 1 &&
          !f.calls.started.length,
          '1r. anything else governs the realm: a scan row for the job');
  f = redecisionFakes();
  lib = new Cls(f.deps);
  t.check(lib.policyChanged({ dn: 'cn=r', pepRoute: 'pep-1/api' }) === '' &&
          lib.policyChanged({ dn: 'cn=access-control',
                              name: 'access-control' }) === '' &&
          !f.calls.scans.length && !f.calls.started.length,
          '1r-ii. a remote PEP route\'s policy and the access-control policy ' +
          'decide no issuance and start nothing');
  f = redecisionFakes({ enabled: false });
  t.check(new Cls(f.deps).policyChanged({ dn: 'cn=x' }) === '' &&
          !f.calls.scans.length && !f.calls.started.length,
          '1s. a realm that does not revoke starts nothing');

  // 1t-1v. A person's write.
  const policies = [{ document: '<Policy><Target/><Rule>' +
    '<AttributeDesignator Category="' + SUBJECT_CAT + '" ' +
    'AttributeId="urn:sts:xacml:attribute:departmentNumber" ' +
    'DataType="x" MustBePresent="false"/>' +
    '<AttributeDesignator AttributeId="employeeType" Category="' +
    SUBJECT_CAT + '" DataType="x"/>' +
    '<AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:' +
    'attribute-category:resource" AttributeId="urn:sts:xacml:attribute:' +
    'mail" DataType="x"/></Rule></Policy>' }];
  t.equal(mod.designatorsOf(policies[0].document).join(),
          'departmentnumber,employeetype',
          '1t. the attributes a policy reads: the access-subject ' +
          'designators, prefixed or bare, lower-cased; another category\'s ' +
          'are not a person\'s');
  f = redecisionFakes({ policies: policies });
  lib = new Cls(f.deps);
  t.check(lib.personAttributesChanged({ username: 'alice',
    before: { mail: ['a@x'], departmentnumber: ['1'] },
    after: { mail: ['b@x'], departmentnumber: ['1'] } }) === -1 &&
          !f.calls.started.length,
          '1u. an attribute no policy reads changes nothing');
  t.check(lib.personAttributesChanged({ username: 'alice',
    before: { departmentNumber: ['1'] },
    after: { departmentnumber: ['2'] } }) === 0 &&
          f.calls.started[0] &&
          f.calls.started[0].units[0].person === 'alice' &&
          f.calls.started[0].change === 'attribute-changed' &&
          !f.calls.started[0].deferAll,
          '1v. one a policy reads re-decides the person\'s tokens, in the ' +
          'write', JSON.stringify(f.calls.started[0] || null));
  log.debug("Leaving redecision().");
}

// ---------------------------------------------------------------------------
// 2. THE JOB, OVER FAKES.
// ---------------------------------------------------------------------------
function fakeRows() {
  log.debug("Entering fakeRows().");
  const maps = new Map();
  log.debug("Leaving fakeRows().");
  return {
    realmMap: function (id) {
      const key = String(id || '');
      if (!maps.has(key)) {
        maps.set(key, new Map());
      }
      return maps.get(key);
    }
  };
}

function fakeClaims() {
  log.debug("Entering fakeClaims().");
  const held = new Set();
  const state = { asked: [], down: false, hold: '' };
  log.debug("Leaving fakeClaims().");
  return {
    state: state,
    claim: function (opts) {
      state.asked.push(String(opts.value));
      if (state.down) {
        return Promise.resolve({ ok: false, reason: 'store', why: 'down' });
      }
      const key = String(opts.value);
      if (held.has(key) || key === state.hold) {
        return Promise.resolve({ ok: false, reason: 'used' });
      }
      held.add(key);
      return Promise.resolve({ ok: true });
    }
  };
}

// A register of `n` tokens, paged `size` at a time by key; `refused` picks
// the jtis the policy now refuses.
function jobFakes(options) {
  log.debug("Entering jobFakes().");
  const o = options || {};
  const calls = { audits: [], errors: [], revoked: [], pages: [],
                  filedUnder: [], heldBy: [] };
  const register = [];
  for (let i = 0; i < (o.n || 0); i++) {
    const jti = 't' + String(i).padStart(4, '0');
    register.push({ jti: jti, kind: 'access_token', revocable: true,
                    claimsAt: (o.after || []).indexOf(jti) >= 0
                      ? AT + 10 * 60 * 1000 : AT - 1000 });
  }
  const size = o.page || 3;
  const deps = {
    log: { debug: function () {}, info: function () {},
           error: function (message) {
             calls.errors.push(String(message));
           } },
    errorCodes: { tag: function (code) {
      return code + ' ';
    } },
    config: { value: function (key) {
      return key === 'oauth2.revokeOnAuthorizationChange' ? 'on' : undefined;
    } },
    mode: { revokesTokensOnAuthorizationChange: function () {
      return false;
    } },
    realms: { DEFAULT_ID: 'default', currentId: function () {
      return 'r832b';
    }, run: function (realm, fn) {
      return fn();
    } },
    audit: { audit: function (event) {
      calls.audits.push(event);
    } },
    stats: {
      revokeHeldBy: function (name, kinds, via, how, predicate) {
        calls.heldBy.push({ name: name, how: how });
        return register.filter(predicate).length;
      },
      revokeFiledUnder: function (keys, predicate, via, how) {
        calls.filedUnder.push({ keys: keys, how: how });
        return register.filter(predicate).length;
      },
      // The job's doors: the same, later.
      revokeHeldByAsync: async function (name, kinds, via, how, predicate) {
        return { revoked: deps.stats.revokeHeldBy(name, kinds, via, how,
                                                  predicate),
                 rows: 1, next: null };
      },
      revokeFiledUnderAsync: async function (keys, predicate, via, how) {
        return { revoked: deps.stats.revokeFiledUnder(keys, predicate, via,
                                                      how),
                 rows: 1, next: null };
      },
      carriedKey: require('../common/admin_stats').carriedKey,
      applicationOfToken: function () {
        return '';
      },
      revoke: function (jti) {
        if (calls.revoked.indexOf(jti) >= 0) {
          return false;
        }
        calls.revoked.push(jti);
        return true;
      },
      tokenLive: function () {
        return true;
      },
      tokensPage: function (after) {
        calls.pages.push(after);
        if (o.pageThrows) {
          throw new Error('the store is down');
        }
        if (o.onPage) {
          o.onPage(after);
        }
        const rest = register.filter(function (one) {
          return !after || one.jti > after;
        });
        const rows = rest.slice(0, size).map(function (one) {
          return { key: one.jti, value: one };
        });
        return { rows: rows,
                 next: rest.length > size ? rows[rows.length - 1].key : '' };
      }
    },
    redecider: function () {
      return { refusal: function (one) {
        return (o.refused || []).indexOf(one.jti) >= 0 ? 'issuance' : '';
      } };
    },
    rows: o.rows || fakeRows(),
    chunks: o.chunks || fakeRows(),
    claims: function () {
      return o.claims;
    },
    scheduler: function () {
      return null;
    },
    newId: o.newId || function () {
      return 'scan-1';
    },
    now: function () {
      return AT;
    },
    slice: 100,
    rowsPerSlice: 1000
  };
  log.debug("Leaving jobFakes().");
  return { deps: deps, calls: calls };
}

async function job(t) {
  log.debug("Entering job().");
  t.log.info('=== 2. the job, over fake dependencies ===');
  const Cls = require('../oauth-oidc/authorization_revocation')
    .AuthorizationRevocation;

  // 2a. A policy write's units go to the job whole.
  let claims = fakeClaims();
  let f = jobFakes({ n: 4, refused: ['t0001', 't0002'], claims: claims });
  let lib = new Cls(f.deps);
  const now = lib.redecisionStarted({ change: 'policy-changed', target: 'p',
    at: AT, deferAll: true,
    units: [{ index: ['r:approver'], carried: {} }] });
  t.check(now === 0 && !f.calls.filedUnder.length &&
          f.deps.rows.realmMap('r832b').size === 1,
          '2a. a policy write revokes nothing in the write: a header and a ' +
          'chunk for the job', 'now ' + now);
  let out = await lib.drain('r832b');
  t.check(out.finished === 1 && f.calls.filedUnder.length === 1 &&
          f.calls.filedUnder[0].keys.join() === 'r:approver' &&
          f.calls.filedUnder[0].how.initiatingEntity === 'policy' &&
          f.calls.audits.length === 1 &&
          f.calls.audits[0].detail.change === 'policy-changed' &&
          f.calls.audits[0].detail.revoked === 2,
          '2b. the drain revokes the refused tokens under the index, as ' +
          'the policy\'s act, and audits the change once with the count',
          JSON.stringify(out) + ' ' + JSON.stringify(f.calls.audits[0]));

  // 2c-2e. A realm-wide scan.
  claims = fakeClaims();
  f = jobFakes({ n: 8, page: 3, refused: ['t0001', 't0004', 't0007'],
                 after: ['t0004'], claims: claims });
  lib = new Cls(f.deps);
  t.check(lib.scanStarted({ change: 'policy-changed', target: 'root',
                            at: AT }) === true &&
          !f.calls.pages.length && !f.calls.revoked.length,
          '2c. a realm-wide change reads no token in the write');
  out = await lib.drain('r832b');
  t.check(out.finished === 1 && f.calls.pages.join('|') ===
            '|t0002|t0005' &&
          f.calls.revoked.join() === 't0001,t0007' &&
          claims.state.asked.join() === ['scan-1|scan|',
            'scan-1|scan|t0002', 'scan-1|scan|t0005'].join(),
          '2d. the register a page per slice, each claimed by its cursor; ' +
          'a refused token revoked; one whose claims were read after the ' +
          'change (t0004) kept', JSON.stringify({ pages: f.calls.pages,
            revoked: f.calls.revoked, asked: claims.state.asked }));
  const row = f.calls.audits[0] || {};
  t.check(f.calls.audits.length === 1 && row.detail &&
          row.detail.tested === 8 && row.detail.revoked === 2 &&
          !f.deps.rows.realmMap('r832b').size,
          '2e. one audit row with the records tested and the count; the ' +
          'row is gone', JSON.stringify(row.detail));

  // 2f. A page that cannot be read.
  claims = fakeClaims();
  f = jobFakes({ n: 4, pageThrows: true, claims: claims });
  lib = new Cls(f.deps);
  lib.scanStarted({ change: 'policy-changed', target: 'root', at: AT });
  out = await lib.drain('r832b');
  t.check(out.failed === 1 && f.deps.rows.realmMap('r832b').size === 1 &&
          f.calls.errors.some(function (one) {
            return /STS-OAUTH-1029/.test(one);
          }) && !f.calls.audits.length,
          '2f. a page that cannot be read is STS-OAUTH-1029 and the change ' +
          'waits for the next run', JSON.stringify(out));

  // 2g. Another node holds the page.
  claims = fakeClaims();
  claims.state.hold = 'scan-1|scan|';
  f = jobFakes({ n: 4, refused: ['t0000'], claims: claims });
  lib = new Cls(f.deps);
  lib.scanStarted({ change: 'policy-changed', target: 'root', at: AT });
  out = await lib.drain('r832b');
  t.check(out.waiting === 1 && !f.calls.pages.length &&
          f.deps.rows.realmMap('r832b').size === 1,
          '2g. a page another node holds is left to it', JSON.stringify(out));

  // 2h. A cursor moved under a page is not written back.
  claims = fakeClaims();
  const shared = fakeRows();
  f = jobFakes({ n: 6, page: 3, claims: claims, rows: shared,
                 onPage: function (after) {
                   if (after === '') {
                     const held = shared.realmMap('r832b').get('scan-1');
                     shared.realmMap('r832b').set('scan-1',
                       Object.assign({}, held, { after: 'zzzz' }));
                   }
                 } });
  lib = new Cls(f.deps);
  lib.scanStarted({ change: 'policy-changed', target: 'root', at: AT });
  out = await lib.drain('r832b');
  const kept = shared.realmMap('r832b').get('scan-1');
  t.check(!!kept && kept.after === 'zzzz' &&
          out.slices === 1 && !out.finished,
          '2h. COMPARE AND SET: a cursor moved under a page stays where its ' +
          'mover put it', JSON.stringify(out));

  // 2i. Two nodes drain one scan.
  claims = fakeClaims();
  const both = fakeRows();
  const revokedOnce = [];
  const a = jobFakes({ n: 9, page: 2, claims: claims, rows: both,
                       refused: ['t0000', 't0003', 't0008'] });
  const b = jobFakes({ n: 9, page: 2, claims: claims, rows: both,
                       refused: ['t0000', 't0003', 't0008'] });
  [a, b].forEach(function (node) {
    node.deps.stats.revoke = function (jti) {
      if (revokedOnce.indexOf(jti) >= 0) {
        return false;
      }
      revokedOnce.push(jti);
      return true;
    };
  });
  new Cls(a.deps).scanStarted({ change: 'policy-changed', target: 'root',
                                at: AT });
  await Promise.all([new Cls(a.deps).drain('r832b'),
                     new Cls(b.deps).drain('r832b')]);
  await new Cls(a.deps).drain('r832b');
  await new Cls(b.deps).drain('r832b');
  t.check(revokedOnce.slice().sort().join() === 't0000,t0003,t0008' &&
          !both.realmMap('r832b').size &&
          a.calls.audits.length + b.calls.audits.length === 1,
          '2i. two nodes draining one scan revoke each refused token once ' +
          'and audit the change once', JSON.stringify(revokedOnce));

  // 2k. At most SCAN_PAGES_PER_RUN pages a run.
  claims = fakeClaims();
  f = jobFakes({ n: 25, page: 1, refused: ['t0000', 't0024'],
                 claims: claims });
  lib = new Cls(f.deps);
  lib.scanStarted({ change: 'policy-changed', target: 'root', at: AT });
  out = await lib.drain('r832b');
  const partway = f.deps.rows.realmMap('r832b').get('scan-1');
  t.check(f.calls.pages.length === 20 && !out.finished &&
          !!partway && partway.after === 't0019' &&
          f.calls.revoked.join() === 't0000',
          '2k. a run walks at most 20 pages and leaves the cursor where it ' +
          'stopped', JSON.stringify(out) + ' ' + f.calls.pages.length);
  out = await lib.drain('r832b');
  t.check(out.finished === 1 && f.calls.pages.length === 25 &&
          f.calls.revoked.join() === 't0000,t0024' &&
          !f.deps.rows.realmMap('r832b').size,
          '2k-ii. and the next run continues from it to the end',
          JSON.stringify(out));

  // 2l. Three scan rows, one walk.
  claims = fakeClaims();
  let n = 0;
  f = jobFakes({ n: 6, page: 3, refused: ['t0002'], claims: claims,
                 newId: function () {
                   n++;
                   return 'scan-' + n;
                 } });
  lib = new Cls(f.deps);
  ['p1', 'p2', 'p3'].forEach(function (target, i) {
    lib.scanStarted({ change: 'policy-changed', target: target,
                      at: AT + i });
  });
  out = await lib.drain('r832b');
  t.check(f.calls.pages.join('|') === '|t0002' && out.finished === 3 &&
          !f.deps.rows.realmMap('r832b').size &&
          f.calls.audits.length === 3 &&
          f.calls.audits.every(function (one) {
            return /one walk for 3 changes/.test(String(one.detail &&
                                                         one.detail.why ||
                                                         one.message || '')) ||
              JSON.stringify(one).indexOf('one walk for 3 changes') >= 0;
          }),
          '2l. three realm policy changes are ONE walk of the register: ' +
          'every row covered, each change audited once',
          JSON.stringify({ pages: f.calls.pages, out: out }));

  // 2m. Two nodes, overlapping edits: no double walk, no scan lost.
  claims = fakeClaims();
  const shared2 = fakeRows();
  let m = 0;
  const nextId = function () {
    m++;
    return 'scan-' + m;
  };
  const pagesBy = { a: [], b: [] };
  let late = null;
  const nodeA = jobFakes({ n: 6, page: 3, claims: claims, rows: shared2,
                           refused: ['t0001'], newId: nextId,
                           onPage: function (after) {
                             pagesBy.a.push(after);
                             if (after === 't0002' && !late) {
                               // An edit arriving on node B mid-walk.
                               late = new Cls(nodeB.deps).scanStarted({
                                 change: 'policy-changed', target: 'p3',
                                 at: AT + 2 });
                             }
                           } });
  const nodeB = jobFakes({ n: 6, page: 3, claims: claims, rows: shared2,
                           refused: ['t0001'], newId: nextId,
                           onPage: function (after) {
                             pagesBy.b.push(after);
                           } });
  new Cls(nodeA.deps).scanStarted({ change: 'policy-changed', target: 'p1',
                                    at: AT });
  new Cls(nodeB.deps).scanStarted({ change: 'policy-changed', target: 'p2',
                                    at: AT + 1 });
  await Promise.all([new Cls(nodeA.deps).drain('r832b'),
                     new Cls(nodeB.deps).drain('r832b')]);
  for (let i = 0; i < 4 && shared2.realmMap('r832b').size; i++) {
    await new Cls(i % 2 ? nodeA.deps : nodeB.deps).drain('r832b');
  }
  const walked = pagesBy.a.concat(pagesBy.b);
  const firstPages = walked.filter(function (one) {
    return one === '';
  }).length;
  const audits = nodeA.calls.audits.concat(nodeB.calls.audits);
  t.check(late === true && firstPages === 2 && walked.length === 4 &&
          !shared2.realmMap('r832b').size && audits.length === 3 &&
          audits.map(function (one) {
            return one.detail && one.detail.target || one.target;
          }).filter(Boolean).length <= 3,
          '2m. TWO NODES, OVERLAPPING EDITS: the two edits before the walk ' +
          'are one walk, the one during it a second, each page walked once ' +
          'per walk by one node, no row left and every change audited once',
          JSON.stringify({ walked: walked, audits: audits.length,
                           left: shared2.realmMap('r832b').size }));

  // 2n. Two drainers at the fold, each on its own copy of the rows (two
  // nodes, the third change replicated to one of them only), sharing the
  // claim store: only the one holding the first page's claim folds.
  const coversWrites = [];
  const copyOf = function (label) {
    const rows = fakeRows();
    const held = rows.realmMap('r832b');
    const plainSet = held.set.bind(held);
    held.set = function (key, value) {
      if (value && Array.isArray(value.covers) &&
          JSON.stringify((held.get(key) || {}).covers) !==
          JSON.stringify(value.covers)) {
        coversWrites.push(label + ':' + value.covers.join('+'));
      }
      return plainSet(key, value);
    };
    return rows;
  };
  const rowsC = copyOf('c');
  const rowsD = copyOf('d');
  const sharedClaims = fakeClaims();
  const walkedN = [];
  let g = 0;
  const gId = function () {
    g++;
    return 'scan-' + g;
  };
  const nodeC = jobFakes({ n: 4, page: 2, claims: sharedClaims,
                           rows: rowsC, refused: ['t0002'], newId: gId,
                           onPage: function (after) {
                             walkedN.push('c:' + after);
                           } });
  const nodeD = jobFakes({ n: 4, page: 2, claims: sharedClaims,
                           rows: rowsD, refused: ['t0002'], newId: gId,
                           onPage: function (after) {
                             walkedN.push('d:' + after);
                           } });
  // The same two changes on both copies, and a third on D's alone.
  [rowsC, rowsD].forEach(function (rows) {
    g = 0;
    const copy = new Cls(Object.assign({}, nodeC.deps, { rows: rows }));
    copy.scanStarted({ change: 'policy-changed', target: 'p1', at: AT });
    copy.scanStarted({ change: 'policy-changed', target: 'p2',
                       at: AT + 1 });
  });
  new Cls(nodeD.deps).scanStarted({ change: 'policy-changed', target: 'p3',
                                    at: AT + 2 });
  coversWrites.length = 0;
  await Promise.all([new Cls(nodeC.deps).drain('r832b'),
                     new Cls(nodeD.deps).drain('r832b')]);
  const firsts = walkedN.filter(function (one) {
    return /:$/.test(one);
  });
  t.check(coversWrites.length === 1 && firsts.length === 1 &&
          !coversWrites.some(function (one) {
            return /^d:/.test(one);
          }),
          '2n. TWO DRAINERS AT THE FOLD, ON TWO COPIES OF THE ROWS: only ' +
          'the one holding the first page\'s claim writes `covers` and ' +
          'walks the first page; the other leaves the walk to it',
          JSON.stringify({ coversWrites: coversWrites, walked: walkedN }));

  // 2j. An attribute change that revoked nothing is not audited.
  claims = fakeClaims();
  f = jobFakes({ n: 2, claims: claims });
  lib = new Cls(f.deps);
  lib.redecisionStarted({ change: 'attribute-changed', target: 'alice',
                          at: AT, units: [{ person: 'alice', carried: {} }] });
  t.check(f.calls.heldBy.length === 1 && !f.calls.audits.length &&
          f.calls.heldBy[0].how.initiatingEntity === 'policy',
          '2j. an attribute change is decided in the write, and one that ' +
          'revoked nothing writes no audit row');
  log.debug("Leaving job().");
}

// ---------------------------------------------------------------------------
// 3. THE SERVICE, IN A CHILD.
// ---------------------------------------------------------------------------
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.R832B_ROOT;
  const OUT = process.env.R832B_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function request(port, method, urlPath, form) {
    return new Promise(function (resolve) {
      const body = form ? new URLSearchParams(form).toString() : '';
      const headers = {};
      if (method !== 'GET') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        res.on('data', function (chunk) { text += chunk; });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch (e) {
            // Not JSON; the reason travels on the result, no logger here.
            parsed = { parseError: e.message };
          }
          resolve({ status: res.statusCode, json: parsed });
        });
      });
      req.end(body);
    });
  }

  function policyOf(blockClient) {
    const alfa = require(ROOT + '/xacml/xacml_alfa');
    const xml = require(ROOT + '/xacml/xacml_xml');
    const text = [
      'namespace r832b {',
      '  attribute dept {',
      '    category = subjectCat',
      '    id = "urn:sts:xacml:attribute:departmentNumber"',
      '    type = string',
      '  }',
      '  attribute res {',
      '    category = resourceCat',
      '    id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
      '    type = string',
      '  }',
      '  policy issuance {',
      '    id = "urn:test:r832b:issuance"',
      '    apply denyOverrides',
      '    rule quarantined {',
      '      deny',
      '      target clause dept == "quarantine"',
      '    }',
      '    rule blocked {',
      '      deny',
      '      target clause res == "' + blockClient + '"',
      '    }',
      '    rule everyone {',
      '      permit',
      '    }',
      '  }',
      '}'].join('\n');
    return xml.writePolicy(alfa.parse(text));
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const applications = require(ROOT + '/common/applications');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const stats = require(ROOT + '/common/admin_stats');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const store = require(ROOT + '/xacml/xacml_store');
    const revocation = require(ROOT + '/oauth-oidc/authorization_revocation');
    const realms = require(ROOT + '/common/realms');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');

    const SECRET = 'r832b-client-secret-0123456789abcdef';
    const CLIENT = 'r832b-client';
    const made = applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthAllowedScope: ['openid', 'offline_access'],
                oauthGrantType: ['password', 'refresh_token'] } });
    note(made && made.ok !== false, 'precondition: the client is registered',
         JSON.stringify(made && (made.errors || made.ok)));
    const C = { client_id: CLIENT, client_secret: SECRET };
    ['r832b-alice', 'r832b-bob', 'r832b-carol', 'r832b-dave', 'r832b-erin']
      .forEach(function (name) {
        ldap.createUser(name, { invent: false });
      });
    const wrote = store.write('role-issuance', policyOf('nobody'),
                              { enabled: true });
    note(wrote && wrote.ok, 'precondition: the issuance policy reading ' +
         'departmentNumber is written', JSON.stringify(wrote));
    // The write is a policy change: drain what it started, so the sections
    // below begin from nothing pending.
    await revocation.drain(realms.DEFAULT_ID);

    const grant = async function (username) {
      const got = await request(port, 'POST', '/oauth2/token',
        Object.assign({ grant_type: 'password', username: username,
                        password: 'anything',
                        scope: 'openid offline_access' }, C));
      return got.json || {};
    };
    const active = async function (token) {
      const r = await request(port, 'POST', '/oauth2/introspect',
        Object.assign({ token: token }, C));
      return r.status === HttpStatus.OK && r.json && r.json.active === true;
    };
    const jtiOf = function (token) {
      try {
        return JSON.parse(Buffer.from(String(token).split('.')[1],
                                      'base64url').toString('utf8')).jti;
      } catch (e) {
        // Not a JWT: no jti, which the assertion reports.
        return 'unreadable: ' + e.message;
      }
    };
    const setDept = function (name, value) {
      const found = ldap.locateEntry(name);
      const stored = found && found.stored;
      if (!stored) {
        return { ok: false, why: 'no entry for ' + name };
      }
      const attributes = {};
      Object.keys(stored.attributes).forEach(function (key) {
        attributes[key] = stored.attributes[key].slice(0);
      });
      attributes.departmentnumber = [value];
      return ldap.writePerson(stored.dn, attributes, {});
    };
    const rowsOf = function (change) {
      return audit.list().filter(function (row) {
        return row.action === 'oauth2.authorization-change-revoked' &&
          row.detail && row.detail.change === change;
      });
    };

    // --- a. an attribute a policy reads ------------------------------------
    const alice = await grant('r832b-alice');
    const bob = await grant('r832b-bob');
    note(alice.access_token && (await active(alice.access_token)) &&
         bob.access_token,
         '3a0. (a control: alice\'s token is active before the change)',
         JSON.stringify(Object.keys(alice)));
    const wroteDept = setDept('r832b-alice', 'quarantine');
    note(wroteDept && wroteDept.ok !== false,
         'precondition: alice\'s departmentNumber is written',
         JSON.stringify(wroteDept).slice(0, 300));
    note(stats.isRevoked(jtiOf(alice.access_token)),
         '3a1. alice\'s attribute now refused by the policy: her access ' +
         'token is revoked IN THE WRITE, before anything is presented');
    note(!(await active(alice.access_token)) &&
         !(await active(alice.refresh_token)),
         '3a2. and her access and refresh tokens are inactive at ' +
         'introspection');
    note(await active(bob.access_token),
         '3a3. bob, whose attributes did not change, keeps his');
    const aRows = rowsOf('attribute-changed');
    note(aRows.length === 1 && Number(aRows[0].detail.revoked) >= 2 &&
         aRows[0].target === 'r832b-alice',
         '3a4. one audit row for the change, with the count',
         JSON.stringify(aRows[0] || null).slice(0, 300));
    const sameAgain = setDept('r832b-bob', 'sales');
    note(sameAgain && sameAgain.ok !== false &&
         (await active(bob.access_token)) &&
         rowsOf('attribute-changed').length === 1,
         '3a5. an attribute change the policy still permits revokes ' +
         'nothing and writes no audit row');

    // --- b. the policy narrowed to refuse the client -----------------------
    const carol = await grant('r832b-carol');
    const dave = await grant('r832b-dave');
    note(carol.access_token && dave.access_token &&
         (await active(carol.access_token)),
         '3b0. (a control: carol\'s and dave\'s tokens are issued and ' +
         'active)');
    const before = rowsOf('policy-changed').length;
    const narrowed = store.write('role-issuance', policyOf(CLIENT),
                                 { enabled: true });
    note(narrowed && narrowed.ok &&
         !stats.isRevoked(jtiOf(carol.access_token)) &&
         !stats.isRevoked(jtiOf(dave.access_token)) &&
         revocation.pendingIn(realms.DEFAULT_ID) === 1,
         '3b1. the policy rewritten to refuse the client revokes nothing ' +
         'in the write: one realm-wide change is waiting for the job',
         JSON.stringify(narrowed) + ' pending ' +
         revocation.pendingIn(realms.DEFAULT_ID));
    note((await active(carol.access_token)) &&
         !stats.isRevoked(jtiOf(carol.access_token)),
         '3b2. NO PER-REQUEST RE-DECISION: carol\'s access token presented ' +
         'at introspection before the job reaches it is still active');
    const refreshed = await request(port, 'POST', '/oauth2/token',
      Object.assign({ grant_type: 'refresh_token',
                      refresh_token: String(carol.refresh_token || '') },
                    C));
    note(carol.refresh_token && refreshed.status >= HttpStatus.BAD_REQUEST &&
         !(refreshed.json && refreshed.json.access_token),
         '3b2-ii. but her next refresh is refused at once: the refresh ' +
         'grant decides the narrowed policy', refreshed.status + ' ' +
         JSON.stringify(refreshed.json).slice(0, 200));
    const drained = await revocation.drain(realms.DEFAULT_ID);
    note(stats.isRevoked(jtiOf(carol.access_token)) &&
         stats.isRevoked(jtiOf(dave.access_token)) &&
         !(await active(carol.access_token)) &&
         revocation.pendingIn(realms.DEFAULT_ID) === 0,
         '3b3. the job decides the realm\'s register again and revokes ' +
         'carol\'s and dave\'s tokens', JSON.stringify(drained));
    const pRows = rowsOf('policy-changed');
    const last = pRows[0] || {};
    note(pRows.length === before + 1 && last.detail &&
         Number(last.detail.tested) >= 4 &&
         Number(last.detail.revoked) >= 2,
         '3b4. one audit row for the change, with the records tested and ' +
         'the count', JSON.stringify(last).slice(0, 300));

    // --- c. the setting off ------------------------------------------------
    store.write('role-issuance', policyOf('nobody'), { enabled: true });
    await revocation.drain(realms.DEFAULT_ID);
    const erin = await grant('r832b-erin');
    config.setOverride('oauth2.revokeOnAuthorizationChange', 'off');
    setDept('r832b-erin', 'quarantine');
    note(erin.access_token && !stats.isRevoked(jtiOf(erin.access_token)) &&
         (await active(erin.access_token)),
         '3c. the setting off: an attribute change revokes nothing ' +
         '(today\'s behaviour)');

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  t.log.info('=== 3. the service, in a child process ===');
  const out = path.join(os.tmpdir(), 'r832b-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', R832B_ROOT: ROOT,
                                  R832B_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died first. Its status and stderr say why.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild(). No findings.");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

module.exports = {
  name: 'policy_narrowing_redecision',
  describe: 'ASVS 5.0.0 8.3.2 (#2321): a policy or an attribute that ' +
            'narrows what is granted re-decides the live tokens it governs',
  run: async function (t) {
    log.debug("Entering run().");
    redecision(t);
    await job(t);
    inAChild(t);
    log.debug("Leaving run().");
  }
};
