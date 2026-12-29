// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval.js
//
// ===========================================================================
// ONE TRANSACTION, APPROVED BY A PERSON AND SPENT ONCE (#3028, section 12).
//
// The real `common/agent_approvals.ts` over a store of its own, the real
// claim store in this process's memory, and a directory and a register this
// file fills. `tests/protocol/sts_agent_approval.js` is the same over HTTP,
// and `agent_approvals_nodes.js` is two nodes.
//
//   A  the transaction a detail names: what it needs, and no other member
//   B  the hash: every field changes it, a missing one makes none
//   C  asking: pending, told once, the same transaction never asked twice
//   D  who may answer, read again when the answer arrives
//   E  the spend: once, concurrently, and not under a refusal
//   F  denied, withdrawn, expired
//   G  the group behind the first approver
//   H  isApproved() spends nothing, and matches() never says yes
//   I  the caps, and a claim store that cannot be asked
//   J  the merge of two copies of a row
//   K  an action that is no payment, and one the delegation does not cover
//   L  a denial that ends the execution session, and stands where it cannot
// ===========================================================================

delete process.env.CONFIG_FILE;

const approvals = require('../common/agent_approvals');
const signals = require('../ssf/agent_signals');
const errorCodes = require('../common/error_codes');
const { MAX_DETAIL_KEYS } = require('../common/properties');
const claims = require('../cluster/cluster_claims');
const mailTemplates = require('../common/mail_templates');

const log = require('bunyan').createLogger({ name: 'agent_approval',
  level: process.env.LOG_LEVEL || 'info' });

const Approvals = approvals.constructor;
const AGENT = 'urn:uuid:11111111-1111-4111-8111-111111111111';
// The agent that acts for the person, through AGENT.
const ACTING = 'urn:uuid:77777777-7777-4777-8777-777777777777';
const OTHER = 'urn:uuid:22222222-2222-4222-8222-222222222222';
const GROUP = 'cn=payers,ou=groups,dc=example,dc=com';
const HOUR = 3600;
const CALLER = { kind: 'person', name: 'alice' };

// A person of the ambient realm, as a verified caller carries it. One with
// no realm is nobody here, and these checks are about the person.
function here(name) {
  log.debug('Entering here().');
  log.debug('Leaving here().');
  return { name: name, realm: require('../common/realms').currentId() };
}

const PAYMENT = { transaction_id: 'inv-1', actions: ['pay'],
                  identifier: 'https://bank.example/accounts/1',
                  payee: 'Acme Ltd', amount: '125.00', currency: 'EUR' };
// An action that is no payment.
const ACTION = { transaction_id: 'del-1', actions: ['delete_record'],
                 identifier: 'https://crm.example/records/4711',
                 details: { name: 'Old "Acme" <record>', reason: 'Copy' } };

let run = 0;

// One world: a clock, a directory, and what was sent and recorded.
function world(over) {
  log.debug('Entering world().');
  run += 1;
  const w = {
    at: 1000000, mails: [], audits: [], gone: [], out: [],
    who: { person: 'alice', group: '' }, group: ['bob', 'carol'],
    ended: null, refused: null, outside: false, kind: 'ciba',
    rel: 'rel-' + run + '-' + Date.now(),
    // The access-control policy's part, which `agent_portal_approval.js` has
    // the real one play.
    decided: null, permits: function (question) {
      return question.relations.join() === 'approver' &&
        question.state.join() === 'session-of-request' &&
        question.caller === CALLER;
    },
    claimsDown: false, claimed: [], ran: [], sessions: {
      'session-1': { id: 'session-1', live: true, endedAt: '',
        delegationId: '', agentId: AGENT.replace('urn:uuid:', '') } }
  };
  w.sessions['session-1'].delegationId = w.rel;
  w.store = Approvals.localStore();
  w.book = new Approvals(Object.assign({
    store: w.store,
    now: function () {
      return w.at;
    },
    setting: function (key) {
      return key === 'agents.approvalLifetimeS' ? HOUR : 300;
    },
    claims: {
      claim: function (opts) {
        w.claimed.push(opts.scope);
        return w.claimsDown ? Promise.resolve({ ok: false, reason: 'store' })
          : claims.claim(opts);
      },
      release: claims.release, digestOf: claims.digestOf
    },
    approvers: {
      of: function () {
        if (w.unread) {
          throw new Error('the directory cannot be read');
        }
        return w.who;
      },
      agents: function (id) {
        return id === w.rel ? [ACTING, AGENT] : [];
      },
      nameOf: function (id) {
        return id === ACTING ? 'Helper' : '';
      },
      available: function (name) {
        if (w.unknown) {
          throw new Error('the directory cannot be read');
        }
        return w.gone.indexOf(name) < 0;
      },
      memberOf: function (name, group) {
        return group === GROUP && w.group.indexOf(name) >= 0;
      },
      members: function () {
        return Promise.resolve(w.group.slice());
      }
    },
    ended: function () {
      return w.ended;
    },
    covers: function () {
      return !w.outside;
    },
    kindOf: function () {
      return typeof w.kind === 'function' ? w.kind() : w.kind;
    },
    schemas: function () {
      return require('./tools/agent_schemas_open');
    },
    sessions: function () {
      return {
        get: function (id) {
          const held = w.sessions[id];
          return held ? { ok: true, session: held } : { ok: false };
        },
        terminate: function (id) {
          w.ran.push(id);
          return w.terminated || { ok: true, session: { live: false } };
        }
      };
    },
    administration: function () {
      return { decide: function (question) {
        w.decided = question;
        return w.permits(question) ? null : errorCodes.mark(
          { ok: false, errors: ['No.'] }, 'STS-AGENT-0499');
      } };
    },
    mail: function () {
      return { send: function (message) {
        w.mails.push(message);
      } };
    },
    audit: function () {
      return { record: function (row) {
        w.audits.push(row);
      } };
    }
  }, over || {}));
  w.asking = function (changed) {
    return Object.assign({
      agentId: AGENT, relationshipId: w.rel, sessionId: 'session-1',
      scopes: ['pay', 'read'], audiences: ['https://bank.example'],
      transaction: PAYMENT, approval: 'ciba', subject: 'uid=alice',
      risk: 'LOW',
      refusal: function () {
        return w.refused;
      }
    }, changed || {});
  };
  w.settle = function (changed) {
    return w.book.settle(w.asking(changed));
  };
  w.id = function (name) {
    const row = w.book.waitingFor(name || 'alice')[0];
    return row ? row.id : '';
  };
  log.debug('Leaving world().');
  return w;
}

function says(t, result, error, code, what) {
  log.debug('Entering says().');
  t.check(!!result && result.ok === false && result.error === error &&
    errorCodes.codeOf(result) === code &&
    JSON.stringify(result).indexOf('STS-') < 0, what,
    JSON.stringify(result) + ' ' + errorCodes.codeOf(result || {}));
  log.debug('Leaving says().');
}

function transactions(t) {
  log.debug('Entering transactions().');
  const detail = Object.assign({ type: Approvals.TYPE }, PAYMENT);
  t.check(JSON.stringify(approvals.readTransaction(detail).transaction) ===
    JSON.stringify(PAYMENT), 'A. a complete detail is read as it was sent');
  const action = Object.assign({ type: Approvals.TYPE }, ACTION);
  t.check(JSON.stringify(approvals.readTransaction(action).transaction) ===
    JSON.stringify(ACTION), 'A. and so is one that is no payment');
  Object.keys(PAYMENT).forEach(function (name) {
    const without = Object.assign({}, detail);
    delete without[name];
    t.check(!!approvals.readTransaction(without).error,
      'A. a detail with no ' + name + ' is refused');
  });
  [['transaction_id', ''], ['transaction_id', ' x'],
   ['actions', 'pay'], ['actions', []], ['actions', ['pay', 'close']],
   ['actions', ['']], ['identifier', 'a\nb'], ['details', {}],
   ['details', []], ['details', 'text'], ['details', { note: 7 }],
   ['details', { note: '' }], ['details', { ' note': 'x' }],
   ['details', { Amount: '1.00' }], ['details', { note: 'a\u202eb' }],
   ['details', JSON.parse('{"__proto__":"x"}')],
   ['details', { note: 'x'.repeat(257) }],
   ['locations', ['https://bank.example']],
   ['payee', 7],
   ['payee', 'Acme\u202eLtd'], ['payee', 'Ac\nme'], ['amount', 125],
   ['amount', '1e3'], ['amount', '-5'], ['amount', '01'],
   ['currency', 'eur'], ['note', 'urgent']].forEach(function (pair) {
    const bad = Object.assign({}, detail);
    bad[pair[0]] = pair[1];
    t.check(!!approvals.readTransaction(bad).error,
      'A. ' + pair[0] + ' ' + JSON.stringify(pair[1]) + ' is refused');
  });
  const many = {};
  for (let i = 0; i < Approvals.DETAIL_CAP; i += 1) {
    many['n' + i] = 'v';
  }
  t.check(!approvals.readTransaction(Object.assign({}, action,
    { details: many })).error, 'A. ten details are read');
  many.more = 'v';
  t.check(!!approvals.readTransaction(Object.assign({}, action,
    { details: many })).error, 'A. and eleven are refused');
  t.check(!!approvals.readTransaction(Object.assign({}, action,
    { amount: '1.00' })).error, 'A. an amount alone is no payment');
  log.debug('Leaving transactions().');
}

function hashes(t) {
  log.debug('Entering hashes().');
  const bound = world().asking();
  const whole = approvals.transactionHash(bound);
  t.check(whole.length > 40, 'B. a whole transaction has a hash', whole);
  const changes = {
    agentId: OTHER, relationshipId: 'another', sessionId: 'session-2',
    scopes: ['pay'], audiences: ['https://other.example']
  };
  Object.keys(changes).forEach(function (name) {
    const other = Object.assign({}, bound);
    other[name] = changes[name];
    t.check(approvals.transactionHash(other) !== whole,
      'B. another ' + name + ' is another hash');
    other[name] = Array.isArray(bound[name]) ? [] : undefined;
    t.check(approvals.transactionHash(other) === '',
      'B. no ' + name + ' is no hash');
  });
  const values = { transaction_id: 'inv-2', actions: ['refund'],
                   identifier: 'https://bank.example/accounts/2',
                   details: { note: 'x' }, payee: 'Acme', amount: '125.0',
                   currency: 'USD' };
  Object.keys(values).forEach(function (name) {
    const other = Object.assign({}, bound, {
      transaction: Object.assign({}, PAYMENT) });
    other.transaction[name] = values[name];
    t.check(approvals.transactionHash(other) !== whole,
      'B. another ' + name + ' is another hash');
  });
  const act = function (changed) {
    log.debug('Entering act().');
    log.debug('Leaving act().');
    return approvals.transactionHash(Object.assign({}, bound, {
      transaction: Object.assign({}, ACTION, changed) }));
  };
  [{ name: 'Other', reason: 'Copy' }, { name: ACTION.details.name },
   { name: ACTION.details.name, reason: 'Copy', more: 'x' },
   { title: ACTION.details.name, reason: 'Copy' }, undefined]
    .forEach(function (details) {
      t.check(act({ details: details }) !== act() && act() !== '',
        'B. details ' + JSON.stringify(details) + ' are another hash');
    });
  t.equal(act({ details: { reason: 'Copy', name: ACTION.details.name } }),
    act(), 'B. the order of the details is not part of it');
  t.check(approvals.transactionHash(Object.assign({}, bound, {
    scopes: ['read', 'pay', 'pay'] })) === whole,
  'B. the order of the scopes is not part of it');
  log.debug('Leaving hashes().');
}

// What the message a person is sent says, rendered as the mail is: that
// something waits, which agents it came through, and nothing of the action
// or the session.
function told(t, w, transaction, step) {
  log.debug('Entering told().');
  const sent = w.mails[w.mails.length - 1];
  const template = mailTemplates.builtIn(sent.template);
  const mail = mailTemplates.render(template,
    Object.assign({ service: 'svc' }, sent.values));
  const all = [mail.subject, mail.text, mail.html].join('\n');
  t.check(all.indexOf('alice') >= 0 && all.indexOf('svc') >= 0,
    step + ' the mail is rendered for the person', all);
  t.check(mail.text.indexOf('Helper > ' + AGENT) >= 0 &&
    mail.html.indexOf('Helper &gt; ' + AGENT) >= 0,
  step + ' it names who acts for them, and whom that went through', all);
  const secret = [w.rel, 'session-1'].concat(
    [transaction.transaction_id, transaction.payee, transaction.amount],
    Object.keys(transaction.details || {}).map(function (one) {
      return transaction.details[one];
    })).filter(Boolean);
  const said = JSON.stringify(sent) + all;
  t.check(!secret.some(function (one) {
    return said.indexOf(one) >= 0;
  }), step + ' and says nothing of the details', said);
  t.check(template.linkOptional === true && !/https?:/.test(all) &&
    JSON.stringify(sent.links) === '{"link":"/portal/agent-approvals"}' &&
    JSON.stringify(template.values) === '["user","agents","asks"]' &&
    Object.keys(sent.values).join() === 'user,agents,asks',
  step + ' and leads to the page, where they sign in', said);
  log.debug('Leaving told().');
}

async function asking(t) {
  log.debug('Entering asking().');
  const w = world();
  says(t, await w.settle({ transaction: undefined }), 'invalid_request',
    'STS-AGENT-0490', 'C. no transaction asks nobody and is refused');
  t.equal(w.mails.length, 0, 'C. and nobody was told');
  says(t, await w.settle(), 'authorization_pending', 'STS-AGENT-0492',
    'C. the first exchange waits');
  says(t, await w.settle(), 'authorization_pending', 'STS-AGENT-0492',
    'C. the next one waits');
  t.check(w.mails.length === 1 && w.mails[0].username === 'alice' &&
    JSON.stringify(w.mails[0]).indexOf('125.00') < 0 &&
    JSON.stringify(w.mails[0]).indexOf('Acme') < 0,
  'C. the person is told once, and not what it is',
  JSON.stringify(w.mails));
  told(t, w, PAYMENT, 'C.');
  const row = w.book.waitingFor('alice')[0];
  t.check(w.book.waitingFor('alice').length === 1 &&
    row.payee === 'Acme Ltd' && row.amount === '125.00' &&
    row.currency === 'EUR' && row.transactionId === 'inv-1' &&
    row.operation === 'pay' && row.resource === PAYMENT.identifier &&
    row.agentId === AGENT && row.agents.join() === [ACTING, AGENT].join() &&
    row.relationshipId === w.rel &&
    row.sessionId === 'session-1' && row.risk === 'LOW' &&
    row.scopes.join() === 'pay,read', 'C. they see all of it',
  JSON.stringify(row));
  t.equal(w.book.waitingFor('mallory').length, 0,
    'C. and nobody else sees it');
  const pairs = [['amount', '999.00'], ['payee', 'Mallory'],
                 ['currency', 'USD'], ['actions', ['refund']],
                 ['identifier', 'https://bank.example/accounts/2'],
                 ['details', { note: 'added' }]];
  for (const pair of pairs) {
    const other = Object.assign({}, PAYMENT);
    other[pair[0]] = pair[1];
    says(t, await w.settle({ transaction: other }), 'invalid_request',
      'STS-AGENT-0491', 'C. the same transaction with another ' + pair[0] +
      ' is refused');
  }
  for (const other of [{ sessionId: 'session-2' }, { scopes: ['pay'] },
    { audiences: ['https://other.example'] }]) {
    says(t, await w.settle(other), 'invalid_request', 'STS-AGENT-0491',
      'C. and with another ' + Object.keys(other)[0]);
  }
  t.equal(w.mails.length, 1, 'C. none of which told anybody again');
  log.debug('Leaving asking().');
}

async function answering(t) {
  log.debug('Entering answering().');
  const w = world();
  await w.settle();
  const id = w.id();
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'mallory', true, {})),
    'STS-AGENT-0499', 'D. somebody who was not asked cannot answer');
  t.equal(errorCodes.codeOf(await w.book.answer('no-such', 'alice', true,
    {})), 'STS-AGENT-0499', 'D. nor can anybody answer what is not there');
  w.gone = ['alice'];
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'alice', true, {})),
    'STS-AGENT-0499', 'D. a person disabled since cannot answer');
  w.gone = [];
  w.who = { person: 'dave', group: '' };
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'alice', true, {})),
    'STS-AGENT-0499', 'D. nor one the delegation no longer names');
  w.who = { person: 'alice', group: '' };
  w.ended = { ok: false };
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'alice', true, {})),
    'STS-AGENT-0502', 'D. an ended delegation cannot be approved');
  t.equal(w.book.waitingFor('alice').length, 0, 'D. and is not listed');
  w.ended = null;
  const both = await Promise.all([
    w.book.answer(id, 'alice', true, { amr: ['pwd'] }),
    w.book.answer(id, 'alice', false, {})]);
  t.equal(both.filter(function (one) {
    return one.ok === true;
  }).length, 1, 'D. two answers at once: one counts');
  const audited = w.audits.map(function (one) {
    return one.action;
  });
  t.check(audited[0] === 'agent.approval.requested' &&
    /^agent\.approval\.(approved|denied)$/.test(audited[1]) &&
    w.audits[1].actor === 'alice' && w.audits[1].detail.asked === 'alice' &&
    audited.length === 2, 'D. the log says who was asked and who answered',
  JSON.stringify(w.audits));
  t.check(w.audits.every(function (one) {
    return one.target === AGENT &&
      one.detail.agents === ACTING + ', ' + AGENT;
  }), 'D. and which agent acts for them, not only the one that asked',
  JSON.stringify(w.audits));
  t.check(w.audits.every(function (one) {
    return Object.keys(one.detail).length <= MAX_DETAIL_KEYS &&
      one.detail.payment === '125.00 EUR to Acme Ltd';
  }), 'D. in as many facts as an audit row keeps', JSON.stringify(w.audits));
  log.debug('Leaving answering().');
}

async function spending(t) {
  log.debug('Entering spending().');
  const w = world();
  await w.settle();
  await w.book.answer(w.id(), 'alice', true, { amr: ['pwd'] });
  says(t, await w.settle({ transaction: Object.assign({}, PAYMENT,
    { amount: '999.00' }) }), 'invalid_request', 'STS-AGENT-0491',
  'E. an approval does not cover another amount');
  w.refused = errorCodes.mark({ ok: false, errors: ['Held.'] },
    'STS-AGENT-0216');
  t.equal(errorCodes.codeOf(await w.settle()), 'STS-AGENT-0216',
    'E. a held agent is refused');
  w.refused = null;
  // The hold is placed while the claim is asked for.
  let calls = 0;
  const late = await w.settle({ refusal: function () {
    calls += 1;
    return calls === 1 ? null : errorCodes.mark({ ok: false,
      errors: ['Held.'] }, 'STS-AGENT-0216');
  } });
  t.equal(errorCodes.codeOf(late), 'STS-AGENT-0216',
    'E. and so is one held while the approval is spent');
  const many = await Promise.all([1, 2, 3, 4, 5].map(function () {
    return w.settle();
  }));
  const won = many.filter(function (one) {
    return one.ok === true;
  });
  t.check(won.length === 1 && many.filter(function (one) {
    return errorCodes.codeOf(one) === 'STS-AGENT-0495';
  }).length === 4, 'E. five at once: one is issued, four are refused, and ' +
    'neither hold spent it', JSON.stringify(many));
  says(t, await w.settle(), 'invalid_grant', 'STS-AGENT-0495',
    'E. a replay is refused');
  t.equal(errorCodes.codeOf(await w.book.answer(w.id(), 'alice', false,
    {})), 'STS-AGENT-0499', 'E. and it cannot be withdrawn any more');
  log.debug('Leaving spending().');
}

// What the delegation asks for when an approval is given and when it is used.
async function strengths(t) {
  log.debug('Entering strengths().');
  const code = function (said) {
    return errorCodes.codeOf(said);
  };
  // The kind that is read before a claim is `first`, and after it `then`.
  const turning = function (first, then) {
    let reads = 0;
    return function () {
      reads += 1;
      return reads === 1 ? first : then;
    };
  };
  let w = world();
  await w.settle();
  w.permits = function (question) {
    w.kindAsked = question.approval;
    return true;
  };
  for (const [kind, expected] of [['ciba', 'ciba'], ['none', 'ciba'],
    ['webauthn', 'webauthn']]) {
    w.kind = kind;
    w.book.refusalOf(w.id(), here('alice'), 'approve', {});
    t.equal(w.kindAsked, expected, 'K. asked for as ciba, of a delegation ' +
      'that says ' + kind + ': the policy is told ' + expected);
    t.equal(w.book.requestFor(w.id(), 'alice').approval, expected,
      'K. and so is the person');
  }
  for (const kind of ['', 'unknown', function () {
    throw new Error('the directory cannot be read');
  }]) {
    w.kind = kind;
    const said = w.book.refusalOf(w.id(), here('alice'), 'approve', {});
    t.check(said && code(said) === 'STS-AGENT-0746',
      'K. a delegation nobody can read takes no approval',
      JSON.stringify(said));
    t.equal(w.book.refusalOf(w.id(), here('alice'), 'deny', {}), null,
      'K. and can still be denied');
    t.equal(code(await w.book.answer(w.id(), 'alice', true, {})),
      'STS-AGENT-0746', 'K. nor is one written down');
  }
  w.kind = turning('ciba', 'webauthn');
  const id = w.id();
  w.kind = turning('ciba', 'webauthn');
  t.equal(code(await w.book.answer(id, 'alice', true, {})),
    'STS-AGENT-0745', 'K. nor one whose kind changed while it was claimed');
  w.kind = 'webauthn';
  t.equal((await w.book.answer(id, 'alice', true, {})).state, 'approved',
    'K. which is then given as what is asked for');
  t.equal((await w.settle({ approval: 'webauthn' })).ok, true,
    'K. and spent as that');

  w = world();
  await w.settle();
  await w.book.answer(w.id(), 'alice', true, {});
  const hash = w.book.transactionHash(w.asking());
  const approved = function () {
    return w.book.isApproved({ agentId: AGENT, relationshipId: w.rel,
                               transactionHash: hash });
  };
  t.equal(approved(), true, 'K. an approval given as ciba is one');
  w.kind = 'webauthn';
  says(t, await w.settle(), 'invalid_grant', 'STS-AGENT-0745',
    'K. and is not spent where webauthn is asked for now');
  says(t, await w.settle({ approval: 'webauthn' }), 'invalid_grant',
    'STS-AGENT-0745', 'K. however the request was made');
  t.equal(approved(), false, 'K. nor does a decision rest on it');
  w.kind = '';
  t.equal(code(await w.settle()), 'STS-AGENT-0496',
    'K. nor is it spent while the delegation cannot be read');
  w.kind = 'ciba';
  t.equal((await w.settle()).ok, true,
    'K. and it was not used up by any of them');

  // An approval that does not say what it was given as.
  for (const given of [undefined, '', 'a word']) {
    w = world();
    await w.settle();
    await w.book.answer(w.id(), 'alice', true, {});
    const key = w.store.keys('hash:' +
      w.book.transactionHash(w.asking()))[0];
    const row = w.store.get(key);
    t.equal(row.given, 'ciba', 'K. an approval says what it was given as');
    w.store.put(key, Object.assign({}, row, { given: given }));
    says(t, await w.settle(), 'invalid_grant', 'STS-AGENT-0745',
      'K. one given as ' + given + ' is not spent');
    t.equal(w.book.isApproved({ agentId: AGENT, relationshipId: w.rel,
      transactionHash: w.book.transactionHash(w.asking()) }), false,
    'K. and no decision rests on it');
  }

  w = world();
  await w.settle();
  const asked = w.id();
  w.unread = true;
  t.equal(code(w.book.refusalOf(asked, here('alice'), 'approve', {})),
    'STS-AGENT-0746', 'K. whom a request waits for has to be read');
  t.equal(code(await w.book.answer(asked, 'alice', true, {})),
    'STS-AGENT-0746', 'K. when it is answered as well');
  t.equal(code(await w.book.answer(asked, 'mallory', true, {})),
    'STS-AGENT-0499', 'K. and somebody who was not asked is told nothing');
  let listed = '';
  try {
    listed = JSON.stringify(w.book.waitingFor('alice'));
  } catch (e) {
    log.debug('Caught in strengths(): ' + e.message);
    listed = 'refused';
  }
  t.equal(listed, 'refused', 'K. and the list is not an empty one');
  w.unread = false;
  t.equal((await w.book.answer(asked, 'alice', true, {})).state, 'approved',
    'K. the request still waits');
  log.debug('Leaving strengths().');
}

async function ending(t) {
  log.debug('Entering ending().');
  let w = world();
  await w.settle();
  await w.book.answer(w.id(), 'alice', false, {});
  says(t, await w.settle(), 'access_denied', 'STS-AGENT-0493',
    'F. a denied transaction is refused');
  w = world();
  await w.settle();
  const id = w.id();
  await w.book.answer(id, 'alice', true, {});
  const race = await Promise.all([w.book.answer(id, 'alice', false, {}),
                                  w.settle()]);
  t.equal(race.filter(function (one) {
    return one.ok === true;
  }).length, 1, 'F. withdrawn or spent, never both');
  w = world();
  await w.settle();
  const told = [];
  const emit = signals.emit;
  signals.emit = function (event) {
    told.push(event);
  };
  const withdrawn = w.id();
  try {
    await w.book.answer(withdrawn, 'alice', true, {});
    await w.book.answer(withdrawn, 'alice', false, {});
  } finally {
    signals.emit = emit;
  }
  t.check(told.length === 1 && told[0].type === 'approval-revoked' &&
    told[0].subject === withdrawn && !!told[0].agent,
  'F. a withdrawal is told once, and an approval is not',
  JSON.stringify(told));
  says(t, await w.settle(), 'access_denied', 'STS-AGENT-0493',
    'F. a withdrawn approval is not spent');
  w = world();
  await w.settle();
  const late = w.id();
  w.at += HOUR * 1000;
  t.equal(errorCodes.codeOf(await w.book.answer(late, 'alice', true, {})),
    'STS-AGENT-0494', 'F. an expired request cannot be approved');
  says(t, await w.settle(), 'expired_token', 'STS-AGENT-0494',
    'F. and is refused to the agent');
  const swept = await w.book.sweep();
  t.check(swept.expired === 1 && w.audits.some(function (one) {
    return one.action === 'agent.approval.expired';
  }), 'F. the job records it', JSON.stringify(swept));
  w.at += Approvals.RETAIN_MS;
  t.check((await w.book.sweep()).removed === 1 && w.store.size() === 0,
    'F. and deletes it later');
  w = world();
  await w.settle();
  await w.book.answer(w.id(), 'alice', true, {});
  w.at += HOUR * 1000;
  says(t, await w.settle(), 'expired_token', 'STS-AGENT-0494',
    'F. an approval nobody used expires');
  log.debug('Leaving ending().');
}

// THE LIFE OF A REQUEST IS FIXED WHEN IT IS ASKED (rcbj's approval job,
// 2026-12-29): the setting as it was then, whatever it is set to after; past
// it the request is on nobody's page and cannot be approved, and the agent is
// refused. An approval nobody used stays the person's to withdraw until then.
// The lifetimes, sixty seconds and an hour, are this file's.
async function lifetime(t) {
  log.debug('Entering lifetime().');
  const SHORT = 60;
  let now = SHORT;
  const w = world({ setting: function (key) {
    return key === 'agents.approvalLifetimeS' ? now : 300;
  } });
  await w.settle();
  const id = w.id();
  now = HOUR;
  const held = w.book.waitingFor('alice')[0] || {};
  t.check(!!id && held.state === 'pending' &&
    Date.parse(held.expiresAt) === w.at + SHORT * 1000,
  'F. a request lives as long as the setting said when it was asked',
  JSON.stringify(held));
  w.at += SHORT * 1000;
  t.check(w.book.waitingFor('alice').length === 0,
    'F. and is on nobody\'s page after that, though the setting is longer ' +
    'now', JSON.stringify(w.book.waitingFor('alice')));
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'alice', true, {})),
    'STS-AGENT-0494', 'F. nor can it be approved then');
  says(t, await w.settle(), 'expired_token', 'STS-AGENT-0494',
    'F. and the agent is refused, with no token');
  const kept = world();
  await kept.settle();
  await kept.book.answer(kept.id(), 'alice', true, {});
  const approved = kept.book.waitingFor('alice');
  t.check(approved.length === 1 && approved[0].state === 'approved',
    'F. an approval nobody used is still on the page, to withdraw',
    JSON.stringify(approved));
  kept.at += HOUR * 1000;
  t.check(kept.book.waitingFor('alice').length === 0,
    'F. until it expires', JSON.stringify(kept.book.waitingFor('alice')));
  log.debug('Leaving lifetime().');
}

async function groups(t) {
  log.debug('Entering groups().');
  let w = world();
  w.who = { person: 'alice', group: GROUP };
  await w.settle();
  const id = w.id();
  t.equal(w.book.waitingFor('bob').length, 0,
    'G. the group is not asked while the person has time');
  w.at += HOUR * 500;
  t.equal((await w.book.sweep()).escalated, 1,
    'G. after half of it, the job asks the group');
  t.check(w.mails.map(function (one) {
    return one.username;
  }).join() === 'alice,bob,carol' && w.id('bob') === id,
  'G. each member is told once', JSON.stringify(w.mails));
  t.equal((await w.book.sweep()).escalated, 0, 'G. and once only');
  w.group = ['carol'];
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'bob', true, {})),
    'STS-AGENT-0499', 'G. a member removed since cannot answer');
  w.group = ['carol', 'erin'];
  t.equal(errorCodes.codeOf(await w.book.answer(id, 'erin', true, {})),
    'STS-AGENT-0499', 'G. nor one added since, who was not asked');
  t.check((await w.book.answer(id, 'carol', true, {})).ok === true &&
    (await w.settle()).ok === true, 'G. a member approves it');
  w = world();
  w.who = { person: 'alice', group: GROUP };
  w.gone = ['alice'];
  await w.settle();
  t.check(w.id('bob') !== '' && w.mails.length === 2,
    'G. a person who is disabled: the group is asked at once');
  w = world();
  w.who = { person: 'alice', group: GROUP };
  w.unknown = true;
  says(t, await w.settle(), 'invalid_request', 'STS-AGENT-0746',
    'G. a person whose state cannot be read: nothing is asked');
  w.unknown = false;
  t.check(!w.mails.length && !w.id('bob') && !w.id('alice'),
    'G. and nobody is asked in their place', JSON.stringify(w.mails));
  await w.settle();
  t.check(!!w.id('alice') && w.mails.length === 1, 'G. until it can be');
  w.unknown = true;
  await w.settle();
  await w.book.sweep();
  w.unknown = false;
  t.check(!!w.id('alice') && !w.id('bob') && w.mails.length === 1,
    'G. a request that waits stays with the person meanwhile',
    JSON.stringify(w.mails));
  w.gone = ['alice'];
  await w.book.sweep();
  t.check(!!w.id('bob'), 'G. and is put to the group once they are known ' +
    'to be disabled');
  w = world();
  w.who = { person: '', group: '' };
  says(t, await w.settle(), 'invalid_request', 'STS-AGENT-0497',
    'G. nobody at all is a refusal');
  w.who = { person: '', group: GROUP };
  w.group = [];
  says(t, await w.settle(), 'invalid_request', 'STS-AGENT-0497',
    'G. and so is a group nobody in can be reached');
  log.debug('Leaving groups().');
}

async function reading(t) {
  log.debug('Entering reading().');
  const w = world();
  const query = { agentId: AGENT, relationshipId: w.rel,
                  transactionHash: approvals.transactionHash(w.asking()) };
  await w.settle();
  t.equal(w.book.isApproved(query), false, 'H. pending is not approved');
  await w.book.answer(w.id(), 'alice', true, {});
  t.check(w.book.isApproved(query) && w.book.isApproved(query),
    'H. approved reads as approved, as often as it is asked');
  t.equal((await w.settle()).ok, true, 'H. and is still there to be spent');
  t.equal(w.book.isApproved(query), true,
    'H. spent, it covers the token that was issued on it');
  [{ agentId: OTHER }, { relationshipId: 'another' },
   { transactionHash: 'x' }, { transactionHash: '' }, { agentId: '' }]
    .forEach(function (other) {
      t.equal(w.book.isApproved(Object.assign({}, query, other)), false,
        'H. not with ' + JSON.stringify(other));
    });
  w.at += 300 * 1000;
  t.equal(w.book.isApproved(query), false,
    'H. and not once that token has expired');
  t.equal(w.book.matches({ agentId: AGENT, relationshipId: w.rel,
    operation: 'pay', resource: 'https://bank.example' }), false,
  'H. an operation and a resource are never an approval');
  log.debug('Leaving reading().');
}

async function limits(t) {
  log.debug('Entering limits().');
  const w = world();
  for (let i = 0; i < Approvals.PENDING_CAP; i += 1) {
    await w.settle({ transaction: Object.assign({}, PAYMENT,
      { transaction_id: 'many-' + i }) });
  }
  says(t, await w.settle(), 'invalid_request', 'STS-AGENT-0498',
    'I. a delegation has so many requests waiting and no more');
  const down = world();
  await down.settle();
  down.claimsDown = true;
  t.equal(errorCodes.codeOf(await down.book.answer(down.id(), 'alice',
    true, {})), 'STS-AGENT-0501', 'I. an answer nobody can claim is refused');
  down.claimsDown = false;
  await down.book.answer(down.id(), 'alice', true, {});
  down.claimsDown = true;
  says(t, await down.settle(), 'temporarily_unavailable', 'STS-AGENT-0496',
    'I. and so is a spend');
  down.claimsDown = false;
  t.equal((await down.settle()).ok, true, 'I. which spent nothing');
  log.debug('Leaving limits().');
}

// Alice denies, and asks that the session ends too.
async function stopping(t) {
  log.debug('Entering stopping().');
  const stop = async function (w, facts) {
    log.debug('Entering stop().');
    await w.settle();
    const said = await w.book.answer(w.id(), 'alice', false,
      Object.assign({ endSession: true, caller: CALLER }, facts || {}));
    log.debug('Leaving stop().');
    return said;
  };
  const row = function (w) {
    log.debug('Entering row().');
    log.debug('Leaving row().');
    return w.audits.filter(function (one) {
      return one.action === 'agent.session.terminated';
    })[0];
  };
  let w = world();
  let said = await stop(w);
  t.check(said.ok === true && said.state === 'denied' &&
    said.sessionEnded === true && w.ran.join() === 'session-1',
  'L. a denial ends the session of the request', JSON.stringify(said));
  t.check(row(w) && row(w).actor === 'alice' &&
    row(w).outcome === 'success' && row(w).target === 'session-1',
  'L. and the audit log says who ended it', JSON.stringify(w.audits));
  w = world();
  said = await stop(w, { endSession: false });
  t.check(said.ok === true && !('sessionEnded' in said) &&
    !w.ran.length && !row(w), 'L. a plain denial ends none',
  JSON.stringify(said));
  w = world();
  await w.settle();
  said = await w.book.answer(w.id(), 'alice', true,
    { endSession: true, caller: CALLER });
  t.check(said.ok === true && !w.ran.length && !row(w) &&
    !('sessionEnded' in said), 'L. nor does an approval',
    JSON.stringify(said));
  said = await w.book.answer(w.id(), 'alice', false,
    { endSession: true, caller: CALLER });
  t.check(said.state === 'cancelled' && w.ran.length === 1,
    'L. withdrawing one can', JSON.stringify(said));
  w = world();
  await w.settle();
  said = await w.book.answer(w.id(), 'mallory', false,
                             { endSession: true, caller: CALLER });
  t.check(said.ok === false && !w.ran.length,
    'L. somebody who was not asked ends nothing', JSON.stringify(said));

  // The denial stands, and the answer says that the session does not.
  const stands = async function (change, code, what) {
    log.debug('Entering stands(). ' + what);
    const one = world();
    change(one);
    const got = await stop(one);
    t.check(got.ok === true && got.state === 'denied' &&
      got.sessionEnded === false && row(one).outcome === 'refused' &&
      row(one).errorCode === code, 'L. the denial stands: ' + what,
    JSON.stringify([got, row(one)]));
    says(t, await one.settle(), 'access_denied', 'STS-AGENT-0493',
      'L. and is what the agent is told: ' + what);
    log.debug('Leaving stands().');
    return one;
  };
  await stands(function (one) {
    one.sessions = {};
  }, 'STS-AGENT-0516', 'no such session');
  await stands(function (one) {
    one.terminated = { ok: false };
  }, 'STS-AGENT-0516', 'the session was not ended');
  await stands(function (one) {
    one.sessions = null;
  }, 'STS-AGENT-0516', 'the sessions cannot be read');
  for (const change of [{ delegationId: 'another' }, { agentId: 'x' }]) {
    const one = await stands(function (each) {
      Object.assign(each.sessions['session-1'], change);
    }, 'STS-AGENT-0515', 'a session of another ' +
      Object.keys(change)[0]);
    t.equal(one.ran.length, 0, 'L. which goes on');
  }
  const refused = await stands(function (one) {
    one.permits = function () {
      return false;
    };
  }, 'STS-AGENT-0515', 'the policy says no');
  t.check(refused.ran.length === 0 && refused.decided.act ===
    'endSession' && refused.decided.kind === 'agent-approval',
  'L. which the policy decides', JSON.stringify(refused.decided));
  w = world();
  w.sessions['session-1'].endedAt = 'then';
  said = await stop(w);
  t.check(said.sessionEnded === true && !w.ran.length,
    'L. one that had ended already has ended', JSON.stringify(said));
  log.debug('Leaving stopping().');
}

function merging(t) {
  log.debug('Entering merging().');
  const merge = Approvals.APPROVAL_ROWS.mergeRow;
  const row = function (over) {
    return Object.assign({ key: 'k', id: 'a', hash: 'h', asked: ['alice'],
      widened: false, state: 'pending' }, over);
  };
  const same = function (a, b, state, what) {
    const one = merge(row(a), row(b));
    const two = merge(row(b), row(a));
    t.check(one.state === state && JSON.stringify(one) ===
      JSON.stringify(two) && JSON.stringify(merge(one, row(a))) ===
      JSON.stringify(one), what, JSON.stringify([one, two]));
  };
  same({ state: 'spent' }, { state: 'approved' }, 'spent',
    'J. spent is not un-spent by an older copy');
  same({ state: 'approved' }, {}, 'approved', 'J. nor approved undone');
  same({ state: 'denied' }, { state: 'approved' }, 'denied',
    'J. a denial beats an approval');
  same({ id: 'b' }, { hash: 'other' }, 'pending',
    'J. two first requests become one');
  same({ asked: ['alice', 'bob'], widened: true }, {}, 'pending',
    'J. and whoever was asked stays asked');
  log.debug('Leaving merging().');
}

async function actions(t) {
  log.debug('Entering actions().');
  const w = world();
  const act = function (changed) {
    log.debug('Entering act().');
    log.debug('Leaving act().');
    return w.settle({ transaction: Object.assign({}, ACTION, changed) });
  };
  w.outside = true;
  says(t, await act(), 'invalid_authorization_details', 'STS-AGENT-0505',
    'K. one the delegation does not cover is refused');
  t.check(w.mails.length === 0 && w.store.size() === 0,
    'K. and nobody was asked');
  w.outside = false;
  says(t, await act(), 'authorization_pending', 'STS-AGENT-0492',
    'K. deleting a record is asked for');
  told(t, w, ACTION, 'K.');
  const row = w.book.waitingFor('alice')[0];
  t.check(row.operation === 'delete_record' &&
    row.resource === ACTION.identifier && JSON.stringify(row.details) ===
    JSON.stringify([{ name: 'name', value: ACTION.details.name,
                      checked: false },
                    { name: 'reason', value: 'Copy', checked: false }]) &&
    !('payee' in row) && !('amount' in row) && !('currency' in row),
  'K. they see the operation, the resource and the details, and no payment',
  JSON.stringify(row));
  await w.book.answer(row.id, 'alice', true, {});
  for (const changed of [{ actions: ['read_record'] },
    { identifier: 'https://crm.example/records/4712' },
    { details: { name: 'Another', reason: 'Copy' } },
    { details: { name: ACTION.details.name } },
    { details: Object.assign({ more: 'x' }, ACTION.details) }]) {
    says(t, await act(changed), 'invalid_request', 'STS-AGENT-0491',
      'K. its approval does not cover ' + JSON.stringify(changed));
  }
  w.outside = true;
  says(t, await act(), 'invalid_authorization_details', 'STS-AGENT-0505',
    'K. nor does it once the delegation no longer covers it');
  w.outside = false;
  t.equal((await act()).ok, true, 'K. it is spent');
  says(t, await act(), 'invalid_grant', 'STS-AGENT-0495', 'K. once');
  const detail = w.audits[0].detail;
  t.check(detail.operation === 'delete_record' &&
    detail.resource === ACTION.identifier &&
    detail.transactionId === 'del-1' && detail.payment === '',
  'K. the log says what it was', JSON.stringify(detail));
  log.debug('Leaving actions().');
}

async function runAll(t) {
  log.debug('Entering runAll().');
  transactions(t);
  hashes(t);
  await asking(t);
  await answering(t);
  await spending(t);
  await strengths(t);
  await ending(t);
  await lifetime(t);
  await groups(t);
  await reading(t);
  await limits(t);
  merging(t);
  await actions(t);
  await stopping(t);
  log.debug('Leaving runAll().');
}

module.exports = {
  name: 'agent_approval',
  describe: 'a person approves one agent transaction, and it is spent once ' +
            '(#3028)',
  run: runAll
};
