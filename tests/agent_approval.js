// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval.js
//
// ===========================================================================
// ONE TRANSACTION, SPENT ONCE (#3028, section 12), in process.
//
// ask stores the approval. redeem hashes only the fields it was
// handed: an omitted field is a mismatch, and so is a different
// amount or payment. The spend is cluster_claims.claim, so two
// redeems at once have one success and the claim store then reports
// the id used. An expired approval, a rejected one, and an approver
// who is the agent are refused without spending it. A second redeem
// of a spent approval is refused. The pending list drops expired
// unspent rows before it refuses a new ask for being full.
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
const MISMATCH_TEXT = 'The approval does not match the transaction.';
const SPENT_TEXT = 'That approval was already spent.';
const EXPIRED_TEXT = 'That approval has expired.';
const REJECTED_TEXT = 'That approval was rejected.';
const AGENT_TEXT = 'An agent cannot approve its own action.';
const FULL = 'The list of approvals is full.';
const PAST = '2000-01-01T00:00:00Z';
const FUTURE = '2099-01-01T00:00:00Z';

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
  const out = Object.assign(body, over || {});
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
    log.debug('Leaving mismatches().');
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

function run(t) {
  log.debug('Entering run().');
  const done = mismatches(t).then(function () {
    return parallel(t);
  }).then(function () {
    return lifecycle(t);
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
    'single spend, and the pending list',
  run: run
};
