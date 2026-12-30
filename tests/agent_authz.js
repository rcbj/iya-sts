// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authz.js
//
// ===========================================================================
// THE TWO POLICIES ABOUT AN AGENT, RULE BY RULE (#3028).
//
// The real `xacml/agent_verdicts.ts`, boundary policy and engine, over facts
// written here. The realm's policy permits, or refuses, as told.
//
//   1. one set of facts every rule passes, and for each rule one change that
//      only it refuses, with its code; no rule is without a row
//   2. each value on its own: what is covered is kept and the rest is not
//   3. what is covered: a value whole, an address beneath a listed one at a
//      path boundary, and nothing by a list that is empty
//   4. every fact a rule reads is needed: without one the answer is no
//   5. a realm policy's refusal is the answer, with its code, and one that
//      a door names is asked as well
// ===========================================================================

delete process.env.CONFIG_FILE;

const verdicts = require('../xacml/agent_verdicts');
const boundary = require('../xacml/agent_boundary');
const functions = require('../xacml/xacml_functions');

const log = require('bunyan').createLogger({ name: 'agent_authz',
  level: process.env.LOG_LEVEL || 'info' });

const POLICY = { name: 'p', id: 'urn:p', revision: 3, digest: 'd' };
const LATER = '2099-01-01T00:00:00.000Z';
const LONG_AGO = '2001-01-01T00:00:00.000Z';
const API = 'https://archive.example/v1';
const LISTS = Object.freeze({ scopes: ['openid', 'archive'],
  audiences: [API], resources: [API], operations: ['read', 'sign'] });
const A = boundary.ACTION;

function link(id, from, to, over) {
  log.debug('Entering link(). ' + id);
  log.debug('Leaving link().');
  return Object.assign({ id: id, status: 'active', expiresAt: LATER,
    notBefore: '', depth: 1, approval: 'none', from: from, to: to,
    operationsListed: true, operationClasses: [], delegates: [],
    unattended: false }, LISTS, over || {});
}

// A person's delegation to one agent and that agent's to a second one, which
// is the one that asks.
function facts(change) {
  log.debug('Entering facts().');
  const out = {
    agentId: 'urn:uuid:b', actor: 'agent:b', owner: 'uid=alice',
    sponsor: 'uid=bob', lifecycle: 'active', capabilities: ['sign'],
    workloads: [], basis: 'delegation', door: 'test', grant: '',
    relationshipId: 'child', delegator: 'urn:uuid:a',
    principal: 'uid=alice', principalKind: 'person', depth: 2,
    chain: [link('child', 'agent:a', 'agent:b'),
      link('root', 'person:alice', 'agent:a',
           { depth: 2, delegates: ['agent:b'] })],
    holders: [], parties: ['agent:b', 'agent:a'], standing: ['stands'],
    sponsors: ['enabled'], lifecycles: ['active', 'restricted'],
    delegatorLifecycle: 'active', hostIds: ['h'],
    hostCount: 1,
    holds: 0, holdsAbove: 0, attestation: 'fresh',
    attestationRequired: true, risk: 'LOW',
    unattended: false, hasUnattended: false, bySponsor: true,
    compromised: false, compromisedAbove: false, directToOnwardOnly: false,
    clientAgents: ['agent:b'],
    sessionId: 's',
    session: { agent: 'agent:b', delegationId: 'child', audience: API,
               expiresAt: LATER, state: 'open' },
    audience: API, semantics: ['delegation'],
    allowedSemantics: ['delegation'], approval: 'not-required',
    approvalKind: 'none', approvedFor: null,
    forbidden: { operations: [], resources: [] },
    classes: [{ from: 'realm', operation: 'read', of: 'read' },
      { from: 'realm', operation: 'sign', of: 'read' }] };
  if (change) {
    change(out);
  }
  if (!out.holders.length) {
    out.holders = out.chain.concat([Object.assign({ id: 'held' }, LISTS,
                                                  out.held || {})]);
  }
  delete out.held;
  log.debug('Leaving facts().');
  return out;
}

function decider(answers, more) {
  log.debug('Entering decider().');
  const asked = [];
  const out = new verdicts.AgentVerdicts(Object.assign(
    verdicts.AgentVerdicts.defaultDeps(), { policy: {
      POLICY_NAME: 'agent-authorization',
      load: function (name) {
        return { name: name, ref: POLICY };
      },
      judgeWith: function (loaded, about) {
        asked.push(Object.assign({ policy: loaded.name }, about));
        return Object.assign({ permit: true, code: '', why: 'yes',
          policy: POLICY }, (answers || {})[loaded.name] || {});
      } } }, more || {}));
  log.debug('Leaving decider().');
  return { asked: asked, ask: function (action, change, questions, more) {
    return out.ask({ action: action, policies: more,
      about: { ok: true, facts: facts(change) },
      questions: questions || [{ operation: 'read', resource: API }] });
  } };
}

// For each rule: the action, the change to the facts, the code, and the
// questions where they are not the usual one.
const RULES = Object.freeze({
  'undelegated': [A.USE, (f) => {
    f.basis = 'nothing';
  }, '0395'],
  'cycle': [A.ISSUE, (f) => {
    f.parties.push('agent:b');
  }, '0075'],
  'direction': [A.ISSUE, (f) => {
    f.chain[0].from = 'agent:c';
  }, '0072'],
  'expired': [A.ISSUE, (f) => {
    f.chain[1].expiresAt = LONG_AGO;
  }, '0077'],
  'no-expiry': [A.ISSUE, (f) => {
    f.chain[0].expiresAt = '';
  }, '0078'],
  'not-live': [A.ISSUE, (f) => {
    f.chain[1].status = 'suspended';
  }, '0072'],
  'depth': [A.ISSUE, (f) => {
    f.chain[1].depth = 1;
  }, '0074'],
  'named': [A.ISSUE, (f) => {
    f.chain[1].delegates = ['agent:c'];
  }, '0076'],
  'approval-unknown': [A.ISSUE, (f) => {
    f.chain[1].approval = 'a word nobody knows';
  }, '0073'],
  'never': [A.USE, (f) => {
    f.forbidden.operations = ['READ'];
  }, '0710'],
  'no-operations': [A.USE, (f) => {
    f.chain[1].operationsListed = false;
  }, '0420'],
  'first-use-off': [A.FIRST_USE, (f) => {
    f.firstUse = false;
  }, '0625'],
  'credential': [A.ISSUE, (f) => {
    f.credential = 'inactive';
  }, '0626'],
  'sponsor': [A.ISSUE, (f) => {
    f.sponsors = ['enabled', 'disabled'];
  }, '0419'],
  'not-person': [A.ISSUE, (f) => {
    f.grant = 'id-jag';
  }, '0288'],
  'widened': [A.ISSUE, (f) => {
    f.chain[1].operations = ['read'];
  }, '0073'],
  'standing': [A.ISSUE, (f) => {
    f.standing = ['gone'];
  }, '0331'],
  'scope-lost': [A.ISSUE, (f) => {
    f.held = { scopes: [] };
  }, '0079'],
  'target-lost': [A.ISSUE, (f) => {
    f.held = { audiences: [] };
  }, '0416'],
  'not-held': [A.REDELEGATE, (f) => {
    f.held = { scopes: ['openid'] };
  }, '0079', [{ scope: 'archive' }]],
  'not-delegate': [A.ISSUE, (f) => {
    f.actor = 'agent:c';
  }, '0107'],
  'other-client': [A.ISSUE, (f) => {
    f.clientAgents = ['agent:b', 'agent:c'];
  }, '0352'],
  'uncovered': [A.ISSUE, null, '0106', [{ scope: 'email' }]],
  'semantics': [A.ISSUE, (f) => {
    f.semantics = ['impersonation'];
  }, '0112'],
  'no-principal': [A.ISSUE, (f) => {
    f.principal = '';
  }, '0397'],
  'no-host': [A.ISSUE, (f) => {
    f.hostCount = 0;
  }, '0215'],
  'held': [A.USE, (f) => {
    f.holds = 1;
  }, '0223'],
  // A hold at the host of the agent above the one that asks.
  'held-above': [A.USE, (f) => {
    f.holdsAbove = 1;
  }, '0986'],
  'lifecycle': [A.ISSUE, (f) => {
    f.lifecycles = ['active', 'suspended'];
  }, '0302'],
  'restricted-delegator': [A.REDELEGATE, (f) => {
    f.delegatorLifecycle = 'restricted';
  }, '0160'],
  'inactive-delegator': [A.REDELEGATE, (f) => {
    f.delegatorLifecycle = 'pending';
  }, '0302'],
  'unassessed': [A.USE, (f) => {
    f.risk = 'REFUSE';
  }, '0537'],
  'attestation': [A.ISSUE, (f) => {
    f.attestation = 'none';
  }, '0372'],
  'session-other': [A.ISSUE, (f) => {
    f.session.agent = 'agent:a';
  }, '0394'],
  'session-ended': [A.ISSUE, (f) => {
    f.session.state = 'ended';
  }, '0092'],
  'no-session': [A.ACT, (f) => {
    f.session = null;
  }, '0441'],
  'compromised': [A.USE, (f) => {
    f.compromised = true;
  }, '0417'],
  'compromised-above': [A.USE, (f) => {
    f.compromisedAbove = true;
  }, '0987'],
  // A person's delegation to an agent that takes them only from another
  // agent (#3676), at a grant and at every later decision about it.
  'onward-only': [A.ISSUE, (f) => {
    f.directToOnwardOnly = true;
  }, '1048'],
  // An absent owner is what it refuses, and that is a fact not known.
  'answerable': [A.ACT, (f) => {
    f.owner = '';
  }, '0123', null, 'unknown'],
  'pause-risk': [A.CONTINUE, (f) => {
    f.pause = { pauseRisk: ['HIGH'], risk: 'HIGH' };
  }, '0713', []],
  'pause-refusals': [A.CONTINUE, (f) => {
    f.pause = { refusals: 3, refusalLimit: 3 };
  }, '0714', []],
  'pause-review': [A.CONTINUE, (f) => {
    f.pause = { reviewDue: LONG_AGO };
  }, '0715', []],
  'pause-drill': [A.CONTINUE, (f) => {
    f.pause = { drillDue: LONG_AGO };
  }, '0716', []],
  'has-sponsor': [A.ISSUE, (f) => {
    Object.assign(f, { basis: 'itself', grant: 'client_credentials',
      delegator: '', relationshipId: '', chain: [], hasUnattended: true });
  }, '0791'],
  'unattended': [A.ISSUE, (f) => {
    f.unattended = true;
    f.chain[1].unattended = true;
  }, '0790'],
  'not-sponsor': [A.ISSUE, (f) => {
    f.unattended = true;
    f.bySponsor = false;
    f.chain.forEach((one) => {
      one.unattended = true;
    });
  }, '0793'],
  'approval-strength': [A.ACCEPT_APPROVAL, (f) => {
    f.approvalGiven = 'ciba';
    f.approvalNeeded = ['none', 'webauthn'];
  }, '0745'],
  'approval': [A.ISSUE, (f) => {
    f.approvalKind = 'ciba';
    f.approval = 'required';
  }, '0353']
});

function refused(t, got, code, reason, what) {
  log.debug('Entering refused(). ' + code);
  t.check(got.ok === false && !got.kept.length && !!got.refused.why &&
    got.refused.code === 'STS-AGENT-' + code &&
    (!reason || got.refused.reason === reason),
  what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving refused().');
}

function eachRule(t, d) {
  log.debug('Entering eachRule().');
  t.log.info('=== 1. each rule ===');
  [A.OPEN_SESSION, A.ISSUE, A.RENEW, A.USE, A.ACT].forEach(function (action) {
    const yes = d.ask(action);
    t.check(yes.ok === true && yes.kept.length === 1 &&
      yes.policy === POLICY, '1. ' + action + ' passes every rule',
    JSON.stringify(yes));
  });
  const named = boundary.build().rules.map(function (rule) {
    return rule.id.split(':').pop();
  }).filter(function (name) {
    return name !== 'delegated';
  });
  t.equal(Object.keys(RULES).sort().join(), named.slice().sort().join(),
    '1. every rule of the boundary has a row here');
  // By the rows and not by the policy: a rule that is gone is asked too.
  Object.keys(RULES).forEach(function (name) {
    const row = RULES[name];
    const before = d.asked.length;
    refused(t, d.ask(row[0], row[1], row[3]), row[2], row[4] || name,
      '1. ' + name);
    t.equal(d.asked.length, before, '1. ' + name + ': the realm\'s policy ' +
      'is not asked');
  });
  log.debug('Leaving eachRule().');
}

// The kind an approval was given as, against every kind that is asked for.
function strength(t) {
  log.debug('Entering strength().');
  t.log.info('=== 1. how strong an approval is ===');
  const order = ['none', 'ciba', 'webauthn'];
  t.equal(boundary.APPROVALS.join(), order.join(), '1. the one order');
  order.forEach(function (given, i) {
    order.forEach(function (needed, j) {
      t.equal(verdicts.acceptsApproval(given, [needed]).ok, i >= j,
        '1. given as ' + given + ' where ' + needed + ' is asked for');
      t.equal(verdicts.acceptsApproval(given, ['none', needed, 'ciba']).ok,
        i >= j && i >= 1, '1. and where ciba is asked for as well');
    });
  });
  for (const [given, needed] of [['', ['none']], ['', []],
    ['ciba', []], ['webauthn', ['']], ['webauthn', ['ciba', 'a word']],
    ['a word', ['none']], ['a word', ['a word']], [undefined, ['none']]]) {
    refused(t, verdicts.acceptsApproval(given, needed), '0745',
      'approval-strength', '1. ' + JSON.stringify([given, needed]) +
      ' is a kind that is missing or not known');
  }
  log.debug('Leaving strength().');
}

// The comparison, against the standard functions that say the same thing.
function begun(t) {
  log.debug('Entering begun().');
  t.log.info('=== 1d. the comparison ===');
  const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
  const type = 'http://www.w3.org/2001/XMLSchema#string';
  const bag = (values) => ({ type: type, values: values });
  const definition = functions.lookup(functions.NOT_BEGUN);
  const left = (asked, passed) => functions.invoke(definition,
    [bag(asked), bag(passed)], {}).values;
  // Every string of up to four of these, and every few of them as the second
  // bag, so that a value begins another in every way there is.
  const words = [''];
  for (let i = 0; i < words.length; i += 1) {
    if (words[i].length < 4) {
      words.push(words[i] + 'a', words[i] + '/', words[i] + '\uD83D');
    }
  }
  let wrong = '';
  let seen = 0;
  for (let i = 0; i < words.length; i += 1) {
    const passed = [words[i], words[(i * 7 + 3) % words.length],
      words[(i * 31 + 11) % words.length]].slice(0, i % 4);
    const slow = words.filter((one) => !passed.some((two) =>
      one.lastIndexOf(two, 0) === 0));
    const fast = left(words, passed);
    seen += slow.length;
    if (JSON.stringify(slow) !== JSON.stringify(fast)) {
      wrong = JSON.stringify([passed, slow.length, fast.length]);
    }
  }
  t.check(!wrong && seen > words.length, '1d. it names what nothing begins',
          wrong || String(seen));
  t.equal(functions.names().indexOf(functions.NOT_BEGUN), -1,
    '1d. and no menu offers it');
  t.check(functions.names().indexOf(F1 + 'string-subset') >= 0,
    '1d. as it does the standard ones');
  log.debug('Leaving begun().');
}

// One evaluation decides a request, and one more what is left of it.
function counted(t) {
  log.debug('Entering counted().');
  let asked = 0;
  const pdp = require('../xacml/xacml_pdp');
  const d = decider({}, { pdp: () => ({ evaluate: function (a, b, c) {
    asked += 1;
    return pdp.evaluate(a, b, c);
  } }) });
  const many = Array.from({ length: 40 }, (_, i) => ({
    resource: (i % 2 ? API : 'https://elsewhere.example') + '/' + i }));
  const got = d.ask(A.USE, null, many);
  t.equal(got.kept.length + ' ' + got.dropped.length, '20 20',
    '2b. half of forty values are kept');
  t.check(got.dropped.every((one) => one.reason === 'uncovered' &&
    one.code === 'STS-AGENT-0395'), '2b. each refusal says why');
  t.equal(asked, 2, '2b. with two evaluations');
  asked = 0;
  const held = d.ask(A.USE, (f) => {
    f.holds = 1;
  }, many);
  t.equal(held.kept.length + ' ' + held.dropped.map((one) => one.reason)
    .sort().filter((one, i, all) => all.indexOf(one) === i).join(),
  '0 held,uncovered', '2b. a hold refuses the values that are covered');
  t.equal(asked, 2, '2b. with two as well');
  log.debug('Leaving counted().');
}

// What was approved is one thing, so a token without it is no token.
function approvedWhole(t, d) {
  log.debug('Entering approvedWhole().');
  t.log.info('=== 1c. what was approved ===');
  const ask = function (operation) {
    return d.ask(A.ISSUE, function (f) {
      f.approvalKind = 'ciba';
      f.approval = 'approved';
      f.approvedFor = { operation: operation, resource: API };
    }, [{ scope: 'openid' }, { operation: operation, resource: API }]);
  };
  const yes = ask('read');
  t.check(yes.ok === true && yes.kept.length === 2, '1c. an approved ' +
    'operation the delegation covers is kept', JSON.stringify(yes));
  refused(t, ask('shred'), '0106', 'uncovered',
    '1c. one it does not cover leaves nothing, the scope included');
  log.debug('Leaving approvedWhole().');
}

// An agent that acts for itself, which asks with client credentials.
function itself(t, d) {
  log.debug('Entering itself().');
  t.log.info('=== 1b. an agent that acts for itself ===');
  const ask = function (change) {
    return d.ask(A.ISSUE, function (f) {
      Object.assign(f, { basis: 'itself', grant: 'client_credentials',
        delegator: '', relationshipId: '', chain: [], holders: [],
        parties: [], standing: [], lifecycles: ['active'], session: null,
        sessionId: '', semantics: [], hostIds: [], hostCount: 0 },
      change || {});
    }, [{ scope: 'archive' }]);
  };
  t.equal(ask().ok, true, '1b. it needs no host');
  const nobody = function (all) {
    return d.ask(A.ISSUE, function (f) {
      f.unattended = true;
      f.chain.forEach((one, i) => {
        one.unattended = all || i === 1;
      });
    });
  };
  t.equal(nobody(true).ok, true, '1b. nobody is present, and every link ' +
    'says that it may');
  refused(t, nobody(false), '0790', 'unattended',
    '1b. one link that does not is enough to refuse');
  refused(t, ask({ holds: 1, hostCount: 1 }), '0223', 'held',
    '1b. a hold at one it has refuses it');
  refused(t, ask({ attestation: 'stale' }), '0372', 'attestation',
    '1b. and so does its evidence');
  log.debug('Leaving itself().');
}

function values(t, d) {
  log.debug('Entering values().');
  t.log.info('=== 2. one value at a time ===');
  const got = d.ask(A.ISSUE, null, [{ scope: 'openid' }, { scope: 'email' },
    { audience: API }, { target: 'https://elsewhere.example' }]);
  t.equal(got.kept.map((one) => one.scope || one.audience).join(' '),
    'openid ' + API, '2. what is covered is kept');
  t.equal(got.dropped.map((one) => one.reason).join(), 'uncovered,uncovered',
    '2. and what is not is dropped');
  t.log.info('=== 3. what is covered ===');
  const covered = function (list, resource) {
    return d.ask(A.USE, function (f) {
      f.chain.forEach(function (one) {
        one.resources = list;
      });
      f.held = { resources: list };
    }, [{ resource: resource }]).ok;
  };
  [[[API], API, true], [[API], API + '/deeds/7', true],
    [[API + '/'], API + '/deeds', true], [[API], API + '0', false],
    [[API], API + '?all=1', false], [[API], API + '/../v2', false],
    [[API], API + '/%2e%2e/v2', false], [[API], API + '/a%2fb', false],
    [[API], API + '/a\nb', false], [[API], API.toUpperCase(), false],
    [['urn:deeds'], 'urn:deeds', true],
    [['urn:deeds'], 'urn:deeds/7', false], [[], API, false],
    [[API], '', false]].forEach(function (row) {
    t.equal(covered(row[0], row[1]), row[2], '3. [' + row[0] + '] and ' +
      JSON.stringify(row[1]));
  });
  ['READ', 'sig', 'signs', 'read/x'].forEach(function (one) {
    refused(t, d.ask(A.ACT, null, [{ operation: one, resource: API }]),
      '0121', 'uncovered', '3. the operation ' + one);
  });
  refused(t, d.ask(A.ACT, function (f) {
    f.chain[0].operations = [];
  }), '0121', 'uncovered', '3. a delegation with no operations');
  log.debug('Leaving values().');
}

function needed(t, d) {
  log.debug('Entering needed().');
  t.log.info('=== 4. a fact that is missing ===');
  ['basis', 'actor', 'owner', 'sponsor', 'principal', 'principalKind',
    'holds', 'hostCount', 'attestation', 'compromised', 'approvalKind',
    'directToOnwardOnly']
    .forEach(function (name) {
      refused(t, d.ask(A.ACT, function (f) {
        f[name] = undefined;
      }), '0123', 'unknown', '4. no ' + name);
    });
  ['parties', 'standing', 'lifecycles', 'sponsors'].forEach(function (name) {
    refused(t, d.ask(A.ACT, function (f) {
      f[name] = [];
    }), '0123', 'unknown', '4. no ' + name);
  });
  const about = { ok: false, reason: 'unreadable', code: '', why: 'away',
                  facts: {} };
  const out = verdicts.ask({ action: A.ACT, about: about });
  refused(t, out, '0442', 'unreadable', '4. a register that is away');
  log.debug('Leaving needed().');
}

function realm(t) {
  log.debug('Entering realm().');
  t.log.info('=== 5. the realm\'s policy ===');
  const no = { permit: false, code: 'STS-AGENT-0122', why: 'no' };
  const got = decider({ 'agent-authorization': no }).ask(A.ACT);
  refused(t, got, '0122', 'policy', '5. its refusal is the answer');
  t.check(got.policy === POLICY, '5. with its document');
  const d = decider({ 'one-agents-own': no });
  t.check(d.ask(A.ACT).ok, '5. a policy nobody named is not asked');
  refused(t, d.ask(A.ACT, null, null, ['one-agents-own']), '0122', 'policy',
    '5. one a door names can only take away');
  const about = d.asked.pop();
  t.check(about.action === A.ACT && about.operation === 'read' &&
    about.resource === API && about.agentId === 'urn:uuid:b',
  '5. and is told what is asked', JSON.stringify(about));
  log.debug('Leaving realm().');
}

function run(t) {
  log.debug('Entering run().');
  const d = decider();
  eachRule(t, d);
  strength(t);
  itself(t, d);
  approvedWhole(t, d);
  begun(t);
  counted(t);
  values(t, d);
  needed(t, d);
  realm(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authz',
  describe: 'the boundary policy refuses an agent for each thing it reads, ' +
            'and the realm\'s policy can only take away (#3028)',
  run: run
};
