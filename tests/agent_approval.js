// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval.js
//
// ===========================================================================
// ONE TRANSACTION, SPENT ONCE (#3028, section 12), in process.
//
// ask stores the approval only when the caller passes a live
// relationship and is that relationship's delegator, and the
// relationship names the agent. redeem hashes only the fields it
// was handed: an omitted field is a mismatch, including the agent
// id the row does store, and so is a different amount or payment.
// The spend is cluster_claims.claim, so two redeems at once have
// one success and the claim store then reports the id used. An
// expired approval, a rejected one, and an approver who is the
// agent are refused without spending it. A second redeem of a
// spent approval is refused. When the ask required webauthn, a
// password amr is refused and does not spend it. When redeem is
// given a second argument, that argument's amr is the
// authentication, and an oauth-client credential that is this
// agent is refused without spending. The pending list drops
// expired unspent rows before it refuses a new ask for being full.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const claims = require('../cluster/cluster_claims');
const approvals = require('../common/agent_approvals');

const log = require('bunyan').createLogger({ name: 'agent-approval',
  level: process.env.LOG_LEVEL || 'info' });

const ASK = 'STS-AGENT-0135';
const MISMATCH = 'STS-AGENT-0136';
const SPENT = 'STS-AGENT-0137';
const EXPIRED_CODE = 'STS-AGENT-0138';
const REJECTED_CODE = 'STS-AGENT-0139';
const AGENT_CODE = 'STS-AGENT-0140';
const AMR_CODE = 'STS-AGENT-0200';
const MISMATCH_TEXT = 'The approval does not match the transaction.';
const SPENT_TEXT = 'That approval was already spent.';
const EXPIRED_TEXT = 'That approval has expired.';
const REJECTED_TEXT = 'That approval was rejected.';
const AGENT_TEXT = 'An agent cannot approve its own action.';
const FULL = 'The list of approvals is full.';
const NAME_REL = 'The relationship was not passed.';
const NOT_DELEGATOR =
  'The caller is not the relationship\'s delegator.';
const NOT_AGENT = 'The relationship does not name the agent.';
const NOT_LIVE = 'The relationship is not live.';
const AMR_TEXT =
  'The approval requires a WebAuthn authentication.';
const PAST = '2000-01-01T00:00:00Z';
const FUTURE = '2099-01-01T00:00:00Z';
const SELF_CLIENT = 'client-self-approval';
const OTHER_CLIENT = 'client-other-approval';
const BOOM_CLIENT = 'client-boom-approval';
const RAW_AGENT = 'RawAgentApproval';

let seq = 0;

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function opened(t, made, what) {
  log.debug('Entering opened().');
  t.check(made.asked.ok === true && clean(made.asked), what,
    JSON.stringify(made.asked));
  log.debug('Leaving opened().');
}

function nid() {
  log.debug('Entering nid().');
  seq += 1;
  const out = 'ap-' + seq + '-' +
    nodeCrypto.randomBytes(3).toString('hex');
  log.debug('Leaving nid().');
  return out;
}

function liveRelationship(body) {
  log.debug('Entering liveRelationship().');
  const out = {
    delegator: body.delegator,
    delegate: body.agentId,
    status: 'active',
    expiresAt: FUTURE
  };
  log.debug('Leaving liveRelationship().');
  return out;
}

function fields(over) {
  log.debug('Entering fields().');
  const body = {
    approvalId: nid(),
    delegator: 'urn:uuid:person-delegator',
    agentId: 'agent-pay',
    relationshipId: 'rel-pay',
    paymentId: 'payment-1',
    amount: 400,
    payee: 'contractor',
    expiresAt: FUTURE,
    approver: 'urn:uuid:person-delegator'
  };
  const extra = over || {};
  const out = Object.assign(body, extra);
  if (!Object.prototype.hasOwnProperty.call(extra, 'relationship')) {
    out.relationship = liveRelationship(out);
  }
  log.debug('Leaving fields().');
  return out;
}

function fresh(over) {
  log.debug('Entering fresh().');
  const body = fields(over);
  const asked = approvals.ask(body);
  log.debug('Leaving fresh().');
  return { body: body, asked: asked };
}

function omit(name) {
  log.debug('Entering omit().');
  const made = fresh();
  const presented = Object.assign({}, made.body);
  delete presented[name];
  const pending = approvals.redeem(presented).then(function (result) {
    return { made: made, result: result };
  });
  log.debug('Leaving omit().');
  return pending;
}

function claimOf(approvalId) {
  log.debug('Entering claimOf().');
  const pending = claims.claim({
    scope: 'agent-approval',
    value: approvalId,
    ttlMs: 60000
  });
  log.debug('Leaving claimOf().');
  return pending;
}

function mismatches(t) {
  log.debug('Entering mismatches().');
  const work = omit('payee').then(function (held) {
    opened(t, held.made, '1. an ask with every field is stored');
    expect(t, held.result, MISMATCH, MISMATCH_TEXT,
      '1. a redeem that omits the payee does not match');
    return approvals.redeem(held.made.body);
  }).then(function (again) {
    t.check(again.ok === true && clean(again),
      '1. the omitted redeem did not spend the approval',
      JSON.stringify(again));
    return omit('amount');
  }).then(function (held) {
    opened(t, held.made, '2. the amount ask is stored');
    expect(t, held.result, MISMATCH, MISMATCH_TEXT,
      '2. a redeem that omits the amount does not match');
    return approvals.redeem(held.made.body);
  }).then(function (again) {
    t.check(again.ok === true && clean(again),
      '2. the omitted amount was not filled from the row',
      JSON.stringify(again));
    const made = fresh({ amount: 400 });
    opened(t, made, '3. the amount is stored as asked');
    const changed = Object.assign({}, made.body, { amount: 401 });
    return approvals.redeem(changed).then(function (result) {
      expect(t, result, MISMATCH, MISMATCH_TEXT,
        '3. a different amount does not match');
      return approvals.redeem(made.body);
    });
  }).then(function (again) {
    t.check(again.ok === true && clean(again),
      '3. the changed amount did not spend the approval',
      JSON.stringify(again));
    const made = fresh();
    opened(t, made, '4. the payment ask is stored');
    const changed = Object.assign({}, made.body, {
      paymentId: 'payment-2'
    });
    return approvals.redeem(changed).then(function (result) {
      expect(t, result, MISMATCH, MISMATCH_TEXT,
        '4. a different payment id does not match');
      return approvals.redeem(made.body);
    });
  }).then(function (again) {
    t.check(again.ok === true && clean(again),
      '4. the other payment id did not spend the approval',
      JSON.stringify(again));
    return omit('agentId');
  }).then(function (held) {
    opened(t, held.made, '4b. the agent-id ask is stored');
    expect(t, held.result, MISMATCH, MISMATCH_TEXT,
      '4b. a redeem that omits the agent id does not match');
    return approvals.redeem(held.made.body);
  }).then(function (again) {
    t.check(again.ok === true && clean(again),
      '4b. the omitted agent id was not filled from the row',
      JSON.stringify(again));
    const made = fresh();
    opened(t, made, '4c. the relationship is not a redeem field');
    const presented = Object.assign({}, made.body);
    delete presented.relationship;
    return approvals.redeem(presented).then(function (result) {
      t.check(result.ok === true && clean(result),
        '4c. redeem does not fill fields from the relationship',
        JSON.stringify(result));
      log.debug('Leaving mismatches().');
    });
  });
  log.debug('Leaving mismatches(). Pending.');
  return work;
}

function parallel(t) {
  log.debug('Entering parallel().');
  const made = fresh();
  opened(t, made, '5. the approval for two redeems is stored');
  const work = Promise.all([
    approvals.redeem(made.body),
    approvals.redeem(made.body)
  ]).then(function (both) {
    const oks = both.filter(function (one) {
      return one.ok === true;
    });
    const nos = both.filter(function (one) {
      return one.ok !== true;
    });
    const lost = nos[0];
    t.check(oks.length === 1 && nos.length === 1 &&
      codeOf(lost) === SPENT && lost.errors &&
      lost.errors.length === 1 && lost.errors[0] === SPENT_TEXT &&
      clean(oks[0]) && clean(lost),
      '5. two redeems at once produce one success',
      JSON.stringify(both));
    return claimOf(made.body.approvalId);
  }).then(function (again) {
    t.check(again.ok === false && again.reason === 'used',
      '5. the approval id is spent in the claim store',
      JSON.stringify(again));
    log.debug('Leaving parallel().');
  });
  log.debug('Leaving parallel(). Pending.');
  return work;
}

function lifecycle(t) {
  log.debug('Entering lifecycle().');
  const expired = fresh({ expiresAt: PAST });
  opened(t, expired, '6. an already past expiry is still stored');
  const work = approvals.redeem(expired.body).then(function (result) {
    expect(t, result, EXPIRED_CODE, EXPIRED_TEXT,
      '6. an expired approval is refused');
    return approvals.redeem(expired.body);
  }).then(function (again) {
    expect(t, again, EXPIRED_CODE, EXPIRED_TEXT,
      '6. the expired redeem did not spend it');
    const rejected = fresh();
    opened(t, rejected, '7. the approval to reject is stored');
    const marked = approvals.reject(rejected.body.approvalId);
    t.check(marked.ok === true && clean(marked),
      '7. reject marks the approval', JSON.stringify(marked));
    return approvals.redeem(rejected.body);
  }).then(function (result) {
    expect(t, result, REJECTED_CODE, REJECTED_TEXT,
      '7. a rejected approval is refused');
    const agent = fresh();
    opened(t, agent, '8. the approval the agent would spend is stored');
    const asAgent = Object.assign({}, agent.body, {
      approver: agent.body.agentId
    });
    return approvals.redeem(asAgent).then(function (refused) {
      expect(t, refused, AGENT_CODE, AGENT_TEXT,
        '8. the agent cannot approve its own action');
      return approvals.redeem(agent.body);
    });
  }).then(function (human) {
    t.check(human.ok === true && clean(human),
      '8. the agent attempt did not spend the approval',
      JSON.stringify(human));
    const urn = fresh();
    opened(t, urn, '9. the urn approval is stored');
    const folded = Object.assign({}, urn.body, {
      approver: 'URN:UUID:' + urn.body.agentId
    });
    return approvals.redeem(folded).then(function (refused) {
      expect(t, refused, AGENT_CODE, AGENT_TEXT,
        '9. the urn is matched regardless of case');
      const asUrn = Object.assign({}, urn.body, {
        approver: 'urn:uuid:' + urn.body.agentId
      });
      return approvals.redeem(asUrn);
    }).then(function (refused) {
      expect(t, refused, AGENT_CODE, AGENT_TEXT,
        '9. the urn:uuid of the agent cannot approve it');
      return approvals.redeem(urn.body);
    });
  }).then(function (human) {
    t.check(human.ok === true && clean(human),
      '9. the urn attempt did not spend the approval',
      JSON.stringify(human));
    const second = fresh();
    opened(t, second, '10. the approval to spend twice is stored');
    return approvals.redeem(second.body).then(function (first) {
      t.check(first.ok === true && clean(first),
        '10. the first redeem spends it', JSON.stringify(first));
      return approvals.redeem(second.body);
    }).then(function (again) {
      expect(t, again, SPENT, SPENT_TEXT,
        '10. a second redeem is already spent');
      return claimOf(second.body.approvalId);
    });
  }).then(function (claimed) {
    t.check(claimed.ok === false && claimed.reason === 'used',
      '10. the second redeem finds the claim already taken',
      JSON.stringify(claimed));
    log.debug('Leaving lifecycle().');
  });
  log.debug('Leaving lifecycle(). Pending.');
  return work;
}

function cap(t) {
  log.debug('Entering cap().');
  const Type = approvals.constructor;
  t.equal(Type.CAP, 10000, '11. the pending cap is 10000');
  const list = new Type(Type.defaultDeps());
  let refused = 0;
  for (let i = 0; i < 10000; i++) {
    const asked = list.ask(fields({
      approvalId: 'cap-exp-' + i,
      expiresAt: PAST
    }));
    if (!asked.ok) {
      refused += 1;
    }
  }
  t.equal(refused, 0, '11. ten thousand expired asks are stored');
  const more = list.ask(fields({
    approvalId: 'cap-exp-more',
    expiresAt: PAST
  }));
  t.check(more.ok === true && clean(more),
    '11. a new ask is not refused while expired rows fill the cap',
    JSON.stringify(more));
  let stored = 0;
  let blocked = null;
  for (let i = 0; i < 10001; i++) {
    const asked = list.ask(fields({
      approvalId: 'cap-live-' + i,
      expiresAt: FUTURE
    }));
    if (asked.ok) {
      stored += 1;
    } else {
      blocked = asked;
      break;
    }
  }
  t.equal(stored, 10000,
    '11. ten thousand live approvals fill the list');
  expect(t, blocked, ASK, FULL, '11. the next live ask is refused');
  log.debug('Leaving cap().');
}

function askOf(body) {
  log.debug('Entering askOf().');
  const result = approvals.ask(body);
  log.debug('Leaving askOf().');
  return result;
}

function withRelationship(body, relationship) {
  log.debug('Entering withRelationship().');
  const out = Object.assign({}, body, { relationship: relationship });
  log.debug('Leaving withRelationship().');
  return out;
}

function parties(t) {
  log.debug('Entering parties().');
  const missing = fields({ relationship: null });
  expect(t, askOf(missing), ASK, NAME_REL,
    '12. a missing relationship is refused');
  const listed = fields({ relationship: [] });
  expect(t, askOf(listed), ASK, NAME_REL,
    '12. a relationship that is a list is not passed');
  const other = fields();
  const notCaller = withRelationship(other, {
    delegator: 'urn:uuid:someone-else',
    delegate: other.agentId,
    status: 'active',
    expiresAt: FUTURE
  });
  expect(t, askOf(notCaller), ASK, NOT_DELEGATOR,
    '13. a caller who is not the delegator is refused');
  const suspendedCaller = withRelationship(other, {
    delegator: 'urn:uuid:someone-else',
    delegate: other.agentId,
    status: 'suspended',
    expiresAt: FUTURE
  });
  expect(t, askOf(suspendedCaller), ASK, NOT_DELEGATOR,
    '13. the caller is checked before the relationship is live');
  const stored = askOf(other);
  t.check(stored.ok === true && clean(stored),
    '13. the refusal did not store the approval',
    JSON.stringify(stored));
  const named = fields();
  const otherAgent = withRelationship(named, {
    delegator: named.delegator,
    delegate: 'other-agent',
    status: 'active',
    expiresAt: FUTURE
  });
  expect(t, askOf(otherAgent), ASK, NOT_AGENT,
    '14. a relationship that names another agent is refused');
  const blankAgent = withRelationship(named, {
    delegator: named.delegator,
    delegate: '   ',
    status: 'active',
    expiresAt: FUTURE
  });
  expect(t, askOf(blankAgent), ASK, NOT_AGENT,
    '14. a relationship with no agent does not name one');
  const cases = [
    { status: 'suspended', expiresAt: FUTURE, what: 'suspended' },
    { status: 'revoked', expiresAt: FUTURE, what: 'revoked' },
    { status: 'expired', expiresAt: FUTURE, what: 'a status of expired' },
    { status: 'active', expiresAt: PAST, what: 'past its expiry' },
    { status: 'ACTIVE', expiresAt: FUTURE, what: 'not exactly active' },
    { expiresAt: FUTURE, what: 'missing a status' },
    { status: 'active', what: 'missing an expiry' },
    { status: 'active', expiresAt: 'tomorrow', what: 'an unreadable expiry' },
    { status: 'active', expiresAt: '', what: 'an empty expiry' }
  ];
  cases.forEach(function (one) {
    const body = fields();
    const relationship = {
      delegator: body.delegator,
      delegate: body.agentId
    };
    if (Object.prototype.hasOwnProperty.call(one, 'status')) {
      relationship.status = one.status;
    }
    if (Object.prototype.hasOwnProperty.call(one, 'expiresAt')) {
      relationship.expiresAt = one.expiresAt;
    }
    expect(t, askOf(withRelationship(body, relationship)), ASK,
      NOT_LIVE, '15. a relationship ' + one.what + ' is not live');
  });
  const folded = fields();
  const upper = withRelationship(folded, {
    delegator: folded.delegator.toUpperCase(),
    delegate: folded.agentId.toUpperCase(),
    status: 'active',
    expiresAt: FUTURE
  });
  const asked = askOf(upper);
  t.check(asked.ok === true && clean(asked),
    '16. the delegator and the agent match regardless of case',
    JSON.stringify(asked));
  const Type = approvals.constructor;
  const deps = Type.defaultDeps();
  const instant = Date.parse(FUTURE);
  deps.now = function () {
    return instant;
  };
  const list = new Type(deps);
  const bounded = fields();
  bounded.relationship = {
    delegator: bounded.delegator,
    delegate: bounded.agentId,
    status: 'active',
    expiresAt: FUTURE
  };
  expect(t, list.ask(bounded), ASK, NOT_LIVE,
    '17. a relationship that expires now is not live');
  deps.now = function () {
    return instant - 1;
  };
  const open = list.ask(bounded);
  t.check(open.ok === true && clean(open),
    '17. a relationship that expires next millisecond is live',
    JSON.stringify(open));
  log.debug('Leaving parties().');
}

function presented(body, amr, keepRequirement) {
  log.debug('Entering presented().');
  const out = Object.assign({}, body, { amr: amr });
  if (!keepRequirement) {
    delete out.requiredAmr;
  }
  log.debug('Leaving presented().');
  return out;
}

function webauthn(t) {
  log.debug('Entering webauthn().');
  const made = fresh({ requiredAmr: 'webauthn' });
  opened(t, made, '18. the WebAuthn approval is stored');
  const work = approvals.redeem(presented(made.body, ['pwd'], false))
    .then(function (result) {
      expect(t, result, AMR_CODE, AMR_TEXT,
        '18. dropping requiredAmr on the redeem does not clear it');
      return approvals.redeem(presented(made.body, 'pwd', true));
    }).then(function (result) {
      expect(t, result, AMR_CODE, AMR_TEXT,
        '18. a password string does not satisfy webauthn');
      return approvals.redeem(presented(made.body, ['password'], false));
    }).then(function (result) {
      expect(t, result, AMR_CODE, AMR_TEXT,
        '18. the word password is not webauthn');
      return approvals.redeem(presented(made.body, ['webauthn-extra'],
        false));
    }).then(function (result) {
      expect(t, result, AMR_CODE, AMR_TEXT,
        '18. a name that only contains webauthn is not the method');
      return approvals.redeem(presented(made.body, undefined, false));
    }).then(function (result) {
      expect(t, result, AMR_CODE, AMR_TEXT,
        '18. a missing amr does not satisfy webauthn');
      const asAgent = presented(made.body, ['webauthn'], false);
      asAgent.approver = made.body.agentId;
      return approvals.redeem(asAgent);
    }).then(function (result) {
      expect(t, result, AGENT_CODE, AGENT_TEXT,
        '18. the agent credential is still refused with webauthn');
      return approvals.redeem(presented(made.body, ['pwd', 'webauthn'],
        false));
    }).then(function (result) {
      t.check(result.ok === true && clean(result),
        '18. an amr that includes webauthn spends the approval',
        JSON.stringify(result));
      return approvals.redeem(presented(made.body, ['webauthn'], false));
    }).then(function (again) {
      expect(t, again, SPENT, SPENT_TEXT,
        '18. the password attempts did not spend it');
      const plain = fresh();
      opened(t, plain, '19. a password approval is stored');
      return approvals.redeem(presented(plain.body, ['pwd'], false));
    }).then(function (result) {
      t.check(result.ok === true && clean(result),
        '19. a password amr is accepted when webauthn was not required',
        JSON.stringify(result));
      const imposed = fresh();
      opened(t, imposed,
        '20. an approval with no stored requirement is stored');
      const body = presented(imposed.body, ['pwd'], false);
      body.requiredAmr = 'webauthn';
      return approvals.redeem(body).then(function (refused) {
        expect(t, refused, AMR_CODE, AMR_TEXT,
          '20. requiredAmr webauthn on the redeem refuses a password');
        return approvals.redeem(presented(imposed.body, ['webauthn'],
          false));
      });
    }).then(function (result) {
      t.check(result.ok === true && clean(result),
        '20. the imposed password redeem did not spend it',
        JSON.stringify(result));
      log.debug('Leaving webauthn().');
    });
  log.debug('Leaving webauthn(). Pending.');
  return work;
}

function clientEvidence(person, clientId) {
  log.debug('Entering clientEvidence().');
  const out = {
    amr: ['webauthn'],
    approver: person,
    credential: { kind: 'oauth-client', clientId: clientId }
  };
  log.debug('Leaving clientEvidence().');
  return out;
}

function clientLookup(clientId) {
  log.debug('Entering clientLookup().');
  if (clientId === BOOM_CLIENT) {
    log.debug('Leaving clientLookup().');
    throw new Error('client lookup failed');
  }
  let answer = { ok: true, agentId: '' };
  if (clientId === SELF_CLIENT) {
    answer = { ok: true, agentId: 'urn:uuid:' + RAW_AGENT };
  } else if (clientId === OTHER_CLIENT) {
    answer = { ok: true, agentId: 'urn:uuid:someone-else' };
  }
  log.debug('Leaving clientLookup().');
  return answer;
}

function installLookup(fn) {
  log.debug('Entering installLookup().');
  const agents = require('../common/agents');
  const owned = Object.prototype.hasOwnProperty.call(
    agents, 'agentForOauthClient');
  const original = agents.agentForOauthClient;
  agents.agentForOauthClient = fn;
  log.debug('Leaving installLookup().');
  return { agents: agents, owned: owned, original: original };
}

function restoreLookup(saved) {
  log.debug('Entering restoreLookup().');
  // The facade is slot.forward. An own property is put back. A
  // method that lived on the prototype is restored by deleting the
  // own property this test added.
  if (saved.owned) {
    saved.agents.agentForOauthClient = saved.original;
  } else {
    delete saved.agents.agentForOauthClient;
  }
  log.debug('Leaving restoreLookup().');
}

function selfClient(t, person) {
  log.debug('Entering selfClient().');
  const raw = fresh({
    requiredAmr: 'webauthn',
    agentId: RAW_AGENT
  });
  opened(t, raw, '23. the raw-id approval is stored');
  const evidence = clientEvidence(person, SELF_CLIENT);
  const rawBody = Object.assign({}, raw.body, {
    amr: ['webauthn'],
    approver: person
  });
  const work = approvals.redeem(rawBody, evidence)
    .then(function (result) {
      expect(t, result, AGENT_CODE, AGENT_TEXT,
        '23. an oauth client of the raw agent cannot spend it');
      const later = Object.assign({}, raw.body, {
        amr: ['webauthn']
      });
      return approvals.redeem(later);
    }).then(function (spent) {
      t.check(spent.ok === true && clean(spent),
        '23. the client refusal did not spend the raw approval',
        JSON.stringify(spent));
      const urnId = 'URN:UUID:' + RAW_AGENT.toUpperCase();
      const urn = fresh({
        requiredAmr: 'webauthn',
        agentId: urnId
      });
      opened(t, urn, '24. the urn approval for that client is stored');
      const urnBody = Object.assign({}, urn.body, {
        amr: ['webauthn'],
        approver: person
      });
      return approvals.redeem(urnBody, evidence)
        .then(function (result) {
          expect(t, result, AGENT_CODE, AGENT_TEXT,
            '24. the urn spelling of that agent cannot spend it');
          return approvals.redeem(urnBody, evidence);
        });
    }).then(function (again) {
      expect(t, again, AGENT_CODE, AGENT_TEXT,
        '24. the client refusal did not spend the urn approval');
      log.debug('Leaving selfClient().');
    });
  log.debug('Leaving selfClient(). Pending.');
  return work;
}

function otherClient(t, person) {
  log.debug('Entering otherClient().');
  const made = fresh({
    requiredAmr: 'webauthn',
    agentId: 'payroll-other'
  });
  opened(t, made, '25. the other-client approval is stored');
  const body = Object.assign({}, made.body, {
    amr: ['pwd'],
    approver: person
  });
  const evidence = clientEvidence(person, OTHER_CLIENT);
  const work = approvals.redeem(body, evidence).then(function (result) {
    t.check(result.ok === true && clean(result),
      '25. another oauth client does not by itself refuse',
      JSON.stringify(result));
    return approvals.redeem(body, evidence);
  }).then(function (again) {
    expect(t, again, SPENT, SPENT_TEXT,
      '25. that redeem spent the approval once');
    log.debug('Leaving otherClient().');
  });
  log.debug('Leaving otherClient(). Pending.');
  return work;
}

function thrownClient(t, person) {
  log.debug('Entering thrownClient().');
  const made = fresh({
    requiredAmr: 'webauthn',
    agentId: 'payroll-throw'
  });
  opened(t, made, '26. the throwing-lookup approval is stored');
  const body = Object.assign({}, made.body, {
    amr: ['webauthn'],
    approver: person
  });
  const evidence = clientEvidence(person, BOOM_CLIENT);
  const work = approvals.redeem(body, evidence).then(function (result) {
    expect(t, result, AGENT_CODE, AGENT_TEXT,
      '26. a lookup that throws does not spend the approval');
    const later = Object.assign({}, made.body, {
      amr: ['webauthn']
    });
    return approvals.redeem(later);
  }).then(function (spent) {
    t.check(spent.ok === true && clean(spent),
      '26. the thrown lookup left the approval unspent',
      JSON.stringify(spent));
    log.debug('Leaving thrownClient().');
  });
  log.debug('Leaving thrownClient(). Pending.');
  return work;
}

function credentialCases(t, person) {
  log.debug('Entering credentialCases().');
  const saved = installLookup(clientLookup);
  let pending;
  try {
    pending = selfClient(t, person).then(function () {
      return otherClient(t, person);
    }).then(function () {
      return thrownClient(t, person);
    });
  } catch (e) {
    restoreLookup(saved);
    log.debug('Caught in credentialCases(): ' +
      ((e && e.message) || e));
    log.debug('Leaving credentialCases().');
    throw e;
  }
  const done = pending.then(function (value) {
    restoreLookup(saved);
    log.debug('Leaving credentialCases().');
    return value;
  }, function (e) {
    restoreLookup(saved);
    log.debug('Caught in credentialCases(): ' +
      ((e && e.message) || e));
    log.debug('Leaving credentialCases().');
    throw e;
  });
  log.debug('Leaving credentialCases(). Pending.');
  return done;
}

function evidence(t) {
  log.debug('Entering evidence().');
  const made = fresh({
    requiredAmr: 'webauthn',
    agentId: 'payroll-agent'
  });
  opened(t, made, '21. the evidence approval is stored');
  const person = made.body.approver;
  const pwdBody = Object.assign({}, made.body, { amr: ['webauthn'] });
  delete pwdBody.approver;
  const work = approvals.redeem(pwdBody, {
    amr: ['pwd'],
    approver: person
  }).then(function (result) {
    expect(t, result, AMR_CODE, AMR_TEXT,
      '21. a body amr of webauthn does not satisfy evidence amr pwd');
    const later = Object.assign({}, made.body, { amr: ['webauthn'] });
    return approvals.redeem(later);
  }).then(function (spent) {
    t.check(spent.ok === true && clean(spent),
      '21. the password evidence did not spend the approval',
      JSON.stringify(spent));
    const second = fresh({
      requiredAmr: 'webauthn',
      agentId: 'payroll-agent'
    });
    opened(t, second, '22. the webauthn evidence approval is stored');
    const body = Object.assign({}, second.body, {
      amr: ['webauthn']
    });
    delete body.approver;
    return approvals.redeem(body, {
      amr: ['webauthn'],
      approver: person
    }).then(function (ok) {
      t.check(ok.ok === true && clean(ok),
        '22. evidence amr webauthn spends the approval once',
        JSON.stringify(ok));
      return approvals.redeem(body, {
        amr: ['webauthn'],
        approver: person
      });
    });
  }).then(function (again) {
    expect(t, again, SPENT, SPENT_TEXT,
      '22. a second redeem of the same approval is already spent');
    return credentialCases(t, person);
  }).then(function () {
    log.debug('Leaving evidence().');
  });
  log.debug('Leaving evidence(). Pending.');
  return work;
}

function run(t) {
  log.debug('Entering run().');
  const done = mismatches(t).then(function () {
    return parallel(t);
  }).then(function () {
    return lifecycle(t);
  }).then(function () {
    parties(t);
    return webauthn(t);
  }).then(function () {
    return evidence(t);
  }).then(function () {
    cap(t);
    log.debug('Leaving run().');
  });
  log.debug('Leaving run(). Pending.');
  return done;
}

module.exports = {
  name: 'agent-approval',
  describe: 'One-transaction agent approval (#3028): the hash, the ' +
    'delegator, the single spend, WebAuthn, evidence, and the ' +
    'pending list',
  run: run
};
