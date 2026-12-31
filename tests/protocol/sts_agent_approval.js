// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_approval.js
//
// ===========================================================================
// ONE TRANSACTION, APPROVED BY THE PERSON, SPENT ONCE (#3028, section 12),
// OVER HTTP.
//
// Alice signs in to a web application. An agent exchanges that token (RFC
// 8693) and names one payment in RFC 9396 `authorization_details`. Alice
// answers in the portal, `POST /account-api/agent-approvals`, with her own
// DPoP-bound token. Every claim is read off the token endpoint, the portal,
// introspection or the audit log.
//
// 1. A delegation that requires approval issues nothing until a person
//    answers, and says `authorization_pending`. The portal shows all of it.
// 2. The agent's own token cannot answer, another person cannot, and the
//    portal's page is empty for them.
// 3. Approved, eight exchanges at once: one token, which carries the
//    payment, lives at most five minutes and has no refresh token.
// 4. A replay is refused, from a new sign-in too.
// 5. An approval covers what was shown: another transaction id asks again,
//    and any other changed member is refused.
// 6. Denied, and withdrawn after approval: `access_denied`.
// 7. A hold and an ended delegation stop an approved payment. The hold
//    spends nothing.
// 8. A `webauthn` delegation: a password cannot approve, a passkey can.
// 9. A request nobody answers goes to the delegation's backup approver
//    group at half its time. Of two members who approve at once one counts,
//    and one who left the group after being asked approves nothing. One who
//    passes a delegation on names no group.
// 10. With no such group nobody else is asked, and the request expires.
// 11. A transaction is refused where nobody is asked, and when it is not
//    whole.
// 13. An action that is no payment, on a delegation that lists operations
//    and resources: deleting one record is shown, approved and spent once.
//    Its approval covers no other operation, resource or detail, and an
//    operation or a resource outside the delegation asks nobody.
// 14. Denied with `endSession`: the execution session of that request ends,
//    and its token with it. Another session of the same agent, under the
//    same delegation, goes on. Somebody who was not asked ends nothing.
// 15. More authentication is asked for: a sign-in that is too old cannot
//    approve, the portal is told to sign in again, and that approves. Step 8
//    is the same for one that is too weak.
// 12. The audit log says who was asked, who answered and what was spent.
//
// It waits a minute, the shortest time a request can be given. `local:
// true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const passkeys = require('./passkey_wire_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_approval',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agp' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const TOKEN_LIFETIME_S = 300;
const SHORTEST_S = 60;
const AT_ONCE = 8;
const CHECKS = 72;

// What a payment is made from: under the address the delegations list, which
// is this realm's own, so it is known once the realm is.
let account = '';

const job = kit.counter(log);

function sleep(ms) {
  log.debug('Entering sleep(). ' + ms);
  log.debug('Leaving sleep().');
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function payment(id, changed) {
  log.debug('Entering payment(). ' + id);
  log.debug('Leaving payment().');
  return Object.assign({ type: 'agent_transaction', transaction_id: id,
    actions: ['pay'], identifier: account, payee: 'Acme Ltd',
    amount: '125.00', currency: 'EUR' }, changed || {});
}

function detailsOf(detail) {
  log.debug('Entering detailsOf().');
  log.debug('Leaving detailsOf().');
  return { authorization_details: JSON.stringify([detail]) };
}

// An OAuth refusal: this error, no token, no code.
function saying(error) {
  log.debug('Entering saying(). ' + error);
  log.debug('Leaving saying().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token && r.text.indexOf('STS-') < 0;
  };
}

function shows(r, error, what) {
  log.debug('Entering shows().');
  job.check(what, function () {
    assert.ok(saying(error)(r), r.status + ' ' + r.text.slice(0, 300));
  });
  log.debug('Leaving shows().');
}

async function waiting(portal, id) {
  log.debug('Entering waiting(). ' + id);
  const r = await portal.page('/portal/agent-approvals');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving waiting().');
  return r.json.rows.filter(function (row) {
    return row.transactionId === id;
  })[0] || null;
}

function answer(portal, action, id, extra) {
  log.debug('Entering answer(). ' + action);
  log.debug('Leaving answer().');
  return portal.api('POST', '/account-api/agent-approvals',
                    Object.assign({ action: action, id: id }, extra || {}));
}

async function detailTypes() {
  log.debug('Entering detailTypes().');
  const r = await kit.call('GET', BASE +
    '/.well-known/openid-configuration');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving detailTypes().');
  return r.json.authorization_details_types_supported || [];
}

async function setting(key, value) {
  log.debug('Entering setting(). ' + key);
  await kit.admin(BASE, '/config/set', { key: key, value: String(value) });
  log.debug('Leaving setting().');
}

// An agent whose delegation from Alice requires an approval.
async function approvedAgent(w, name, terms, raw) {
  log.debug('Entering approvedAgent(). ' + name);
  const made = await w.agent(name, true);
  const given = Object.assign({ scopes: [w.scope],
    heldScopes: [w.scope], audiences: [w.audience],
    operations: ['pay', 'refund'], approval: 'ciba' }, terms || {});
  const sponsor = given.sponsor || w.dn;
  delete given.sponsor;
  if (raw) {
    // The answer itself, for one that is to be refused.
    log.debug('Leaving approvedAgent(). Raw.');
    return kit.call('POST', BASE + '/admin-api/agent-delegations/grant',
      Object.assign({ delegator: w.dn, delegate: made.urn, sponsor: sponsor,
        expiresAt: '2099-01-01T00:00:00Z' }, given));
  }
  made.delegation = (await kit.delegate(BASE, w.dn, made.urn, sponsor,
    given)).id;
  log.debug('Leaving approvedAgent().');
  return made;
}

function badRequest(r) {
  log.debug('Entering badRequest().');
  log.debug('Leaving badRequest().');
  return r.status === HttpStatus.BAD_REQUEST;
}

// Asks for one payment and has it approved, as the ways to try it again.
async function approved(w, portal, agent, id) {
  log.debug('Entering approved(). ' + id);
  const subject = await w.signIn();
  const go = function (changed, extra) {
    return w.exchange(agent.client, subject, Object.assign(
      detailsOf(payment(id, changed)), extra || {}));
  };
  const asked = await go();
  assert.ok(saying('authorization_pending')(asked),
    id + ': ' + asked.text.slice(0, 300));
  const row = await waiting(portal, id);
  assert.ok(row, id + ' is not in the portal');
  const said = await answer(portal, 'approve', row.id);
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  log.debug('Leaving approved().');
  return { go: go, id: row.id };
}

async function askedAndSpent(w, alice, bob, agent) {
  log.debug('Entering askedAndSpent().');
  const subject = await w.signIn();
  const go = function () {
    return w.exchange(agent.client, subject, detailsOf(payment('one')));
  };
  shows(await w.exchange(agent.client, subject), 'invalid_request',
    '1. an exchange that names no transaction is refused');
  shows(await go(), 'authorization_pending',
    '1. one that does gets no token, and is told to wait');
  shows(await go(), 'authorization_pending', '1. and to wait again');
  const row = await waiting(alice, 'one');
  job.check('1. the portal shows the agent, the delegation, the session ' +
    'and the payment', function () {
    assert.ok(row, 'nothing waits');
    assert.strictEqual(row.agentId, agent.urn);
    assert.strictEqual(row.relationshipId, agent.delegation);
    assert.ok(row.sessionId && row.risk && row.expiresAt,
              JSON.stringify(row));
    assert.deepStrictEqual([row.payee, row.amount, row.currency],
      ['Acme Ltd', '125.00', 'EUR']);
    assert.deepStrictEqual(row.scopes, [w.scope]);
    assert.deepStrictEqual(row.audiences, [w.audience]);
    assert.strictEqual(row.state, 'pending');
  });
  const drawn = await alice.draw('/portal/agent-approvals');
  job.check('1. and draws it with its two answers', function () {
    ['Acme Ltd', '125.00', 'data-act="approve"', 'data-act="deny"']
      .forEach(function (text) {
        assert.ok(drawn.html.indexOf(text) >= 0, 'not drawn: ' + text +
          ' in ' + drawn.status + ' ' + drawn.html.slice(0, 1500));
      });
  });

  const own = await w.token(agent.client,
    { grant_type: 'client_credentials' });
  assert.ok(exchangeKit.issued(own), own.text.slice(0, 300));
  const asAgent = await kit.call('POST',
    BASE + '/account-api/agent-approvals', { action: 'approve', id: row.id },
    { Authorization: 'Bearer ' + own.json.access_token });
  job.check('2. the agent\'s own token cannot answer', function () {
    assert.ok(asAgent.status === HttpStatus.UNAUTHORIZED ||
      asAgent.status === HttpStatus.FORBIDDEN, asAgent.status + ' ' +
      asAgent.text.slice(0, 300));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0499', function () {
    return answer(bob, 'approve', row.id);
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST;
  });
  const seen = await waiting(bob, 'one');
  job.check('2. nor can a person who was not asked, who sees nothing',
    function () {
      assert.strictEqual(seen, null);
    });
  shows(await go(), 'authorization_pending', '2. and still nobody answered');

  const said = await answer(alice, 'approve', row.id);
  job.check('3. Alice approves it', function () {
    assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  });
  const many = await Promise.all(Array.from({ length: AT_ONCE }, go));
  const won = many.filter(exchangeKit.issued);
  job.check('3. of eight exchanges at once, one is issued a token',
    function () {
      assert.strictEqual(won.length, 1, many.map(function (r) {
        return r.status + ' ' + (r.json.error || 'issued');
      }).join(', '));
      assert.strictEqual(many.filter(saying('invalid_grant')).length,
        AT_ONCE - 1);
    });
  const token = won[0].json;
  job.check('3. it is short and cannot be refreshed', function () {
    assert.ok(token.expires_in > 0 &&
      token.expires_in <= TOKEN_LIFETIME_S, String(token.expires_in));
    assert.strictEqual(token.refresh_token, undefined);
  });
  const claims = JSON.parse(Buffer.from(token.access_token.split('.')[1],
    'base64url').toString('utf8'));
  job.check('3. and says which payment it is for', function () {
    assert.deepStrictEqual(claims.authorization_details, [payment('one')]);
  });
  shows(await go(), 'invalid_grant', '4. a replay is refused');
  shows(await w.exchange(agent.client, await w.signIn(),
    detailsOf(payment('one'))), 'invalid_grant',
  '4. and so is one after she signs in again');
  log.debug('Leaving askedAndSpent().');
}

// AN A2A TASK (#3721): a transaction that names one is asked about as any
// other, and the agent is told where and until when the person can answer.
async function forATask(w, alice, agent) {
  log.debug('Entering forATask().');
  const subject = await w.signIn();
  const go = function (task) {
    return w.exchange(agent.client, subject, detailsOf(payment('task',
      task ? { details: { a2a_task_id: task } } : {})));
  };
  const plain = await w.exchange(agent.client, subject,
    detailsOf(payment('no-task')));
  const asked = await go('task-7');
  const row = await waiting(alice, 'task');
  job.check('A2A. a request that names no task is answered as before',
    function () {
      assert.deepStrictEqual(Object.keys(plain.json).sort(),
        ['error', 'error_description'], plain.text);
    });
  job.check('A2A. one that names a task is told where and until when',
    function () {
      assert.strictEqual(asked.status, HttpStatus.BAD_REQUEST, asked.text);
      assert.strictEqual(asked.json.error, 'authorization_pending');
      assert.strictEqual(asked.json.approval_uri,
        BASE + '/portal/agent-approvals');
      assert.ok(asked.json.expires_in > 0, asked.text);
      assert.ok(asked.json.interval > 0, asked.text);
    });
  job.check('A2A. the person is shown the task', function () {
    assert.ok(row && JSON.stringify(row).indexOf('task-7') >= 0,
      JSON.stringify(row));
  });
  const said = await answer(alice, 'approve', row.id);
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const other = await go('task-8');
  const none = await go('');
  const good = await go('task-7');
  job.check('A2A. the approval is for that task and no other', function () {
    assert.ok(!other.json.access_token, other.text);
    assert.ok(!none.json.access_token, none.text);
    assert.ok(exchangeKit.issued(good), good.text.slice(0, 300));
  });
  log.debug('Leaving forATask().');
}

async function bound(w, alice, agent) {
  log.debug('Entering bound().');
  const two = await approved(w, alice, agent, 'two');
  for (const changed of [{ amount: '125.01' }, { payee: 'Acme Ltd.' },
    { currency: 'USD' }, { actions: ['refund'] },
    { identifier: account + '2' },
    { details: { note: 'added' } }]) {
    shows(await two.go(changed), 'invalid_request',
      '5. an approval does not cover another ' + Object.keys(changed)[0]);
  }
  shows(await two.go({ transaction_id: 'two-b' }), 'authorization_pending',
    '5. another transaction id is another question');
  const row = await waiting(alice, 'two-b');
  const denied = await answer(alice, 'deny', row.id);
  assert.strictEqual(denied.status, HttpStatus.OK, denied.text);
  shows(await two.go({ transaction_id: 'two-b' }), 'access_denied',
    '6. which she denies');
  const again = await answer(alice, 'approve', row.id);
  job.check('6. and cannot approve afterwards', function () {
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
                       again.text.slice(0, 300));
  });
  const good = await two.go();
  job.check('5. none of which touched the approval itself', function () {
    assert.ok(exchangeKit.issued(good), good.text.slice(0, 300));
  });
  const three = await approved(w, alice, agent, 'three');
  const back = await answer(alice, 'deny', three.id);
  assert.strictEqual(back.status, HttpStatus.OK, back.text);
  shows(await three.go(), 'access_denied',
    '6. an approval taken back is not spent');
  log.debug('Leaving bound().');
}

async function stopped(w, alice, agent) {
  log.debug('Entering stopped().');
  const four = await approved(w, alice, agent, 'four');
  const hosts = await kit.call('GET', BASE +
    '/admin-api/agent-hosts?q=' + encodeURIComponent(agent.client));
  const host = (hosts.json.rows || hosts.json.hosts || [])
    .filter(function (one) {
      return JSON.stringify(one).indexOf(agent.client) >= 0;
    })[0];
  assert.ok(host, 'no host of ' + agent.client + ': ' +
    hosts.text.slice(0, 300));
  const hold = await kit.hold(BASE, w.dn, host.id);
  await kit.refusedAs(BASE, 'STS-AGENT-0223', function () {
    return four.go();
  }, saying('invalid_request'));
  job.check('7. a held agent cannot spend an approval', function () {});
  await kit.admin(BASE, '/agent-holds/restore', { holdId: hold });
  const after = await four.go();
  job.check('7. and the hold did not spend it', function () {
    assert.ok(exchangeKit.issued(after), after.text.slice(0, 300));
  });
  const five = await approved(w, alice, agent, 'five');
  await kit.admin(BASE, '/agent-delegations/revoke',
                  { id: agent.delegation });
  const gone = await five.go();
  job.check('7. a revoked delegation is issued nothing', function () {
    assert.ok(!exchangeKit.issued(gone) &&
      gone.status === HttpStatus.BAD_REQUEST, gone.text.slice(0, 300));
  });
  log.debug('Leaving stopped().');
}

async function withPasskey(w, alice) {
  log.debug('Entering withPasskey().');
  const agent = await approvedAgent(w, 'key', { approval: 'webauthn' });
  const subject = await w.signIn();
  const go = function () {
    return w.exchange(agent.client, subject, detailsOf(payment('key')));
  };
  shows(await go(), 'authorization_pending', '8. the agent waits');
  const row = await waiting(alice, 'key');
  const refused = await kit.refusedAs(BASE, 'STS-AGENT-0503', function () {
    return answer(alice, 'approve', row.id);
  }, function (r) {
    return r.status === HttpStatus.FORBIDDEN;
  });
  job.check('8. a password cannot approve, and the portal is told what can',
    function () {
      assert.strictEqual(refused.json.stepUp.acrValues, 'phr',
                         refused.text.slice(0, 300));
    });
  const keys = passkeys.kit('sts_agent_approval', { log: log });
  const realm = { id: REALM, base: BASE, api: BASE + '/admin-api' };
  await keys.client(realm);
  const key = keys.authenticator({});
  const enrolled = await keys.enrol(alice, key);
  assert.ok(enrolled.done && enrolled.done.status === HttpStatus.OK,
    'the passkey: ' + JSON.stringify(enrolled.done || enrolled.begun)
      .slice(0, 400));
  const typed = await keys.typed(realm, w.username, { password: w.password });
  assert.ok(typed.step, 'no passkey step: ' + keys.said(typed.answer));
  const signed = await keys.ceremony(typed.step, function (armed) {
    return key.assert(armed.challenge);
  });
  assert.ok(keys.redirected(signed), 'the passkey sign-in: ' +
    keys.said(signed));
  const strong = await portalSignin.signInToThePortal(BASE, w.username, null,
    { cookie: signed.cookie });
  const said = await answer(strong, 'approve', row.id);
  job.check('8. a passkey approves it', function () {
    assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  });
  const got = await go();
  job.check('8. and the token is issued', function () {
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
  });
  log.debug('Leaving withPasskey().');
}

// The ones that take a minute, asked together. Bob, Carl and Dora are the
// backup approver group; Dora leaves it after she was asked.
async function inTime(w, alice, bob, bobName) {
  log.debug('Entering inTime().');
  const group = 'agp-' + STAMP;
  await kit.admin(BASE, '/groups/create', { group: group });
  const others = [];
  for (const name of ['agp-carl-' + STAMP, 'agp-dora-' + STAMP]) {
    await registry.ensurePerson(BASE, name, w.password);
    others.push(await portalSignin.signInToThePortal(BASE, name, null,
      { password: w.password }));
  }
  const [carl, dora] = others;
  for (const member of [bobName, 'agp-carl-' + STAMP,
    'agp-dora-' + STAMP]) {
    await kit.admin(BASE, '/groups/add-member',
                    { group: group, member: member });
  }
  const bobDn = await kit.personDn(BASE, bobName);
  const groupDn = 'cn=' + group + ',ou=groups,' +
    bobDn.slice(bobDn.toLowerCase().indexOf(',ou=users,') +
                ',ou=users,'.length);
  await setting('agents.approvalLifetimeS', SHORTEST_S);
  await kit.refusedAs(BASE, 'STS-AGENT-0706', function () {
    return approvedAgent(w, 'badgroup', { backupApproverGroup: bobDn },
                         true);
  }, badRequest);
  const agent = await approvedAgent(w, 'slow',
    { backupApproverGroup: group });
  const below = await w.agent('below', true);
  const upper = await approvedAgent(w, 'upper', { delegates: [below.urn],
    depth: 2, backupApproverGroup: groupDn });
  await kit.refusedAs(BASE, 'STS-AGENT-0707', function () {
    return kit.call('POST', BASE + '/admin-api/agent-delegations/grant', {
      delegator: upper.urn, delegate: below.urn, sponsor: w.dn,
      parent: upper.delegation, backupApproverGroup: groupDn });
  }, badRequest);
  job.check('9. a person is no backup group, and one who passes a ' +
    'delegation on names none', function () {});
  const alone = await approvedAgent(w, 'alone');
  const subject = await w.signIn();
  const go = function (id) {
    return w.exchange(agent.client, subject, detailsOf(payment(id)));
  };
  const began = Date.now();
  shows(await go('wide'), 'authorization_pending', '9. asked of Alice');
  shows(await go('left'), 'authorization_pending', '9. and a second');
  const own = await w.signIn();
  const late = function () {
    return w.exchange(alone.client, own, detailsOf(payment('late')));
  };
  shows(await late(), 'authorization_pending',
    '10. and one with no backup approver group');
  const early = await waiting(bob, 'wide');
  job.check('9. the backup group is not asked at first', function () {
    assert.strictEqual(early, null);
  });
  await sleep(Math.max(0, began + SHORTEST_S * 500 + 1000 - Date.now()));
  shows(await go('wide'), 'authorization_pending',
    '9. at half its time nobody has answered');
  shows(await go('left'), 'authorization_pending', '9. either of them');
  shows(await late(), 'authorization_pending', '10. nor this one');
  const row = await waiting(bob, 'wide');
  const seen = [await waiting(carl, 'wide'), await waiting(dora, 'left')];
  job.check('9. and each member of the group is asked', function () {
    assert.ok(row && row.state === 'pending', JSON.stringify(row));
    assert.ok(seen[0] && seen[1], JSON.stringify(seen));
  });
  const nobody = [await waiting(bob, 'late'), await waiting(carl, 'late')];
  job.check('10. without one nobody else is asked', function () {
    assert.deepStrictEqual(nobody, [null, null]);
  });
  await kit.leaveGroup(BASE, group, { username: 'agp-dora-' + STAMP,
                                      password: w.password });
  const removed = await answer(dora, 'approve', seen[1].id);
  const still = await waiting(alice, 'left');
  job.check('9. one who left the group after being asked approves nothing',
    function () {
      assert.ok(removed.status !== HttpStatus.OK, removed.text.slice(0, 300));
      assert.ok(still && still.state === 'pending', JSON.stringify(still));
    });
  const both = await Promise.all([answer(bob, 'approve', row.id),
    answer(carl, 'approve', row.id)]);
  job.check('9. of two members who approve at once one counts', function () {
    assert.strictEqual(both.filter(function (one) {
      return one.status === HttpStatus.OK;
    }).length, 1, both.map(function (one) {
      return one.status + ' ' + one.text.slice(0, 200);
    }).join(' | '));
  });
  const got = await go('wide');
  job.check('9. and it is issued', function () {
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
  });
  const last = await waiting(alice, 'late');
  assert.ok(last, 'late is not waiting');
  await sleep(Math.max(0, Date.parse(last.expiresAt) + 1000 - Date.now()));
  shows(await late(), 'expired_token',
    '10. a request nobody answered expires');
  const tooLate = await answer(alice, 'approve', last.id);
  job.check('10. and cannot be approved any more', function () {
    assert.strictEqual(tooLate.status, HttpStatus.BAD_REQUEST,
                       tooLate.text.slice(0, 300));
  });
  log.debug('Leaving inTime().');
}

async function notOffered(w) {
  log.debug('Entering notOffered().');
  const plain = await w.agent('plain');
  const subject = await w.signIn();
  const ok = await w.exchange(plain.client, subject);
  job.check('11. a delegation that needs no approval asks for none',
    function () {
      assert.ok(exchangeKit.issued(ok), ok.text.slice(0, 300));
    });
  // An operation of its delegation, which runs alone.
  await kit.refusedAs(BASE, 'STS-AGENT-0490', function () {
    return w.exchange(plain.client, subject, detailsOf({
      type: 'agent_transaction', transaction_id: 'plain', actions: ['read'],
      identifier: w.audience }));
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token;
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0490', function () {
    return w.exchange(plain.client, subject,
      detailsOf(payment('plain', { amount: 125 })));
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST &&
      r.json.error === 'invalid_authorization_details';
  });
  job.check('11. so its token cannot claim an approved action, and an ' +
    'amount that is not a string is refused', function () {});
  log.debug('Leaving notOffered().');
}

// Deleting one record, under a delegation that lists what may be done.
async function notAPayment(w, alice) {
  log.debug('Entering notAPayment().');
  const records = w.audience + 'records';
  const agent = await approvedAgent(w, 'crm', {
    operations: ['delete_record', 'read_record'] });
  const subject = await w.signIn();
  const act = function (changed) {
    return w.exchange(agent.client, subject, detailsOf(
      Object.assign({ type: 'agent_transaction', transaction_id: 'del',
        actions: ['delete_record'], identifier: records + '/4711',
        details: { name: 'Old <Acme>', reason: 'Copy' } }, changed || {})));
  };
  await kit.refusedAs(BASE, 'STS-AGENT-0505', function () {
    return act({ transaction_id: 'no-1', actions: ['close_account'] });
  }, saying('invalid_authorization_details'));
  // One at another service than the token asked for is not a request to
  // decide: a transaction's token is for the service its resource is under.
  await kit.refusedAs(BASE, 'STS-AGENT-0985', function () {
    return act({ transaction_id: 'no-1',
      identifier: 'https://elsewhere.example/records/4711' });
  }, saying('invalid_target'));
  const asked = await waiting(alice, 'no-1');
  job.check('13. an operation or a resource outside the delegation asks nobody',
    function () {
      assert.strictEqual(asked, null);
    });
  shows(await act(), 'authorization_pending', '13. deleting a record waits');
  const row = await waiting(alice, 'del');
  job.check('13. the portal says what, on what, and every detail',
    function () {
      assert.deepStrictEqual([row.operation, row.resource, row.details],
        ['delete_record', records + '/4711',
         [{ name: 'name', value: 'Old <Acme>', checked: false },
          { name: 'reason', value: 'Copy', checked: false }]]);
      assert.ok(!('payee' in row) && !('amount' in row),
                JSON.stringify(row));
    });
  const drawn = await alice.draw('/portal/agent-approvals');
  job.check('13. and draws it, escaped, with no payment', function () {
    assert.ok(drawn.html.indexOf('Old &lt;Acme&gt;') >= 0 &&
      drawn.html.indexOf('Old <Acme>') < 0 &&
      drawn.html.indexOf('data-field="payee"') < 0,
    drawn.html.slice(0, 2000));
  });
  const said = await answer(alice, 'approve', row.id);
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  for (const changed of [{ actions: ['read_record'] },
    { identifier: records + '/4712' },
    { details: { name: 'Another', reason: 'Copy' } },
    { details: { name: 'Old <Acme>' } }]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0491', function () {
      return act(changed);
    }, saying('invalid_request'));
    job.check('13. its approval is refused for ' + JSON.stringify(changed),
      function () {});
  }
  const got = await act();
  job.check('13. it is issued a token for that operation alone', function () {
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
    const claims = JSON.parse(Buffer.from(
      got.json.access_token.split('.')[1], 'base64url').toString('utf8'));
    assert.strictEqual(claims.authorization_details[0].identifier,
                       records + '/4711');
    assert.deepStrictEqual(claims.operations, ['delete_record']);
  });
  shows(await act(), 'invalid_grant', '13. once');
  log.debug('Leaving notAPayment().');
}

// One agent at work twice at once, archiving records. Alice stops one.
async function endsOne(w, alice, bob) {
  log.debug('Entering endsOne().');
  const agent = await approvedAgent(w, 'twice', {
    operations: ['archive_record', 'delete_record'] });
  const work = async function (name) {
    log.debug('Entering work(). ' + name);
    const session = await kit.openSession(BASE, agent.urn, agent.delegation,
      w.audience);
    const subject = await w.signIn();
    const act = function (id, operation) {
      return w.exchange(agent.client, subject, Object.assign(detailsOf({
        type: 'agent_transaction', transaction_id: name + id,
        actions: [operation], identifier: w.audience + 'records/' + id,
        details: { reason: 'Closed' } }), { agent_session: session.id }));
    };
    assert.ok(saying('authorization_pending')(
      await act('1', 'archive_record')), name + ' does not wait');
    const said = await answer(alice, 'approve',
      (await waiting(alice, name + '1')).id);
    assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
    const got = await act('1', 'archive_record');
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
    log.debug('Leaving work().');
    return { id: session.id, act: act, token: got.json.access_token };
  };
  const one = await work('one-');
  const two = await work('two-');
  const live = [await w.introspect(one.token), await w.introspect(two.token)];
  assert.deepStrictEqual(live.map(function (seen) {
    return [seen.active, seen.sessionId];
  }), [[true, one.id], [true, two.id]]);
  shows(await one.act('2', 'delete_record'), 'authorization_pending',
    '14. a second action in a session waits');
  const row = await waiting(alice, 'one-2');
  const drawn = await alice.draw('/portal/agent-approvals');
  const stranger = await answer(bob, 'deny', row.id, { endSession: 'yes' });
  const still = await w.introspect(one.token);
  job.check('14. somebody who was not asked ends no session', function () {
    assert.strictEqual(stranger.status, HttpStatus.BAD_REQUEST,
                       stranger.text.slice(0, 300));
    assert.strictEqual(still.active, true);
    assert.ok(drawn.html.indexOf('data-act="deny-end"') >= 0,
              'the choice is not drawn');
  });
  const both = await answer(alice, 'approve', row.id, { endSession: 'yes' });
  job.check('14. nor does an approval', function () {
    assert.strictEqual(both.status, HttpStatus.BAD_REQUEST,
                       both.text.slice(0, 300));
    assert.ok(both.text.indexOf('STS-') < 0, both.text.slice(0, 300));
  });
  const said = await answer(alice, 'deny', row.id, { endSession: 'yes' });
  const dead = await w.introspect(one.token);
  const other = await w.introspect(two.token);
  const about = [await kit.session(BASE, one.id),
                 await kit.session(BASE, two.id)];
  job.check('14. denied, and its session ended: that token stops',
    function () {
      assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
      assert.strictEqual(said.json.sessionEnded, true, said.text);
      assert.strictEqual(dead.active, false);
      assert.strictEqual(about[0].session.endReason, 'terminated');
    });
  job.check('14. and the other session\'s does not', function () {
    assert.strictEqual(other.active, true);
    assert.strictEqual(about[1].session.live, true);
  });
  const more = await one.act('3', 'archive_record');
  job.check('14. nothing more is asked for in the ended one', function () {
    assert.ok(more.status === HttpStatus.BAD_REQUEST &&
      !more.json.access_token &&
      more.json.error !== 'authorization_pending', more.text.slice(0, 300));
  });
  shows(await two.act('2', 'delete_record'), 'authorization_pending',
    '14. and the other goes on, under the same delegation');
  const itsOwn = function (all) {
    return all.filter(function (each) {
      return each.target === one.id;
    });
  };
  const rows = await kit.auditRows(BASE, 'per=200' +
    '&action=agent.session.terminated', function (all) {
    return itsOwn(all).length > 0;
  });
  job.check('14. the audit log says that she ended it', function () {
    const mine = itsOwn(rows.rows);
    assert.strictEqual(mine.length, 1, rows.text.slice(0, 500));
    assert.strictEqual(mine[0].actor, w.username);
  });
  log.debug('Leaving endsOne().');
}

// Alice's sign-in is a minute old by now, and that is too old here.
async function signsInAgain(w, alice) {
  log.debug('Entering signsInAgain().');
  const agent = await approvedAgent(w, 'again');
  const subject = await w.signIn();
  const go = function () {
    return w.exchange(agent.client, subject, detailsOf(payment('again')));
  };
  assert.ok(saying('authorization_pending')(await go()), 'it does not wait');
  await setting('agents.approvalAuthenticationAgeS', SHORTEST_S / 2);
  const row = await waiting(alice, 'again');
  const old = await kit.refusedAs(BASE, 'STS-AGENT-0503', function () {
    return answer(alice, 'approve', row.id);
  }, function (r) {
    return r.status === HttpStatus.FORBIDDEN;
  });
  job.check('15. a sign-in that is too old is asked for another',
    function () {
      assert.deepStrictEqual([old.json.stepUp.prompt,
                              old.json.stepUp.maxAge],
        ['login', SHORTEST_S / 2], old.text.slice(0, 300));
    });
  const now = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const said = await answer(now, 'approve', row.id);
  const got = await go();
  job.check('15. which approves it', function () {
    assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
  });
  await setting('agents.approvalAuthenticationAgeS', TOKEN_LIFETIME_S);
  log.debug('Leaving signsInAgain().');
}

async function audited(w, agent) {
  log.debug('Entering audited().');
  const rows = async function (action, which) {
    return (await kit.auditRows(BASE, 'per=200&action=' + action,
      function (all) {
        return all.some(which || Boolean);
      })).rows;
  };
  const of = function (row) {
    return row.target === agent.urn &&
      row.detail && row.detail.transactionId === 'one' &&
      row.detail.operation === 'pay' && row.detail.resource === account;
  };
  const requested = (await rows('agent.approval.requested', of)).filter(of);
  const said = (await rows('agent.approval.approved', of)).filter(of);
  const spent = (await rows('agent.approval.spent', of)).filter(of);
  job.check('12. one row each says who was asked, who answered, and that ' +
    'it was spent', function () {
    assert.deepStrictEqual([requested.length, said.length, spent.length],
      [1, 1, 1]);
    assert.strictEqual(requested[0].detail.asked, w.username);
    assert.strictEqual(said[0].actor, w.username);
    assert.strictEqual(spent[0].detail.answeredBy, w.username);
    assert.strictEqual(spent[0].detail.approvalId,
                       requested[0].detail.approvalId);
  });
  const every = [(await rows('agent.approval.requested')).length,
    (await rows('agent.approval.spent')).length];
  let counted = {};
  for (let i = 0; i < 40; i += 1) {
    const r = await kit.call('GET', BASE + '/admin-api/metrics');
    counted = r.json.agents || {};
    if (counted.approvalsRequested >= every[0] &&
        counted.approvalsSpent >= every[1]) {
      break;
    }
    // Another process's count arrives with its change log.
    await sleep(250);
  }
  job.check('12. the metrics count each request and each approval spent',
    function () {
      assert.deepStrictEqual([counted.approvalsRequested,
        counted.approvalsSpent], every);
    });
  for (const action of ['escalated', 'denied', 'cancelled']) {
    const found = await rows('agent.approval.' + action);
    job.check('12. ' + action + ' is recorded', function () {
      assert.ok(found.length >= 1);
    });
  }
  log.debug('Leaving audited().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent approvals (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const w = await exchangeKit.world(BASE);
  account = w.audience + 'accounts/1';
  const bobName = 'agp-bob-' + STAMP;
  await registry.ensurePerson(BASE, bobName, w.password);
  const alice = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  const bob = await portalSignin.signInToThePortal(BASE, bobName, null,
    { password: w.password });
  const plain = await detailTypes();
  const agent = await approvedAgent(w, 'pay');
  const types = await detailTypes();
  job.check('0. the realm advertises agent_transaction, last, once an ' +
    'agent can ask for a token', function () {
    assert.ok(plain.indexOf('openid_credential') >= 0, plain.join());
    assert.ok(plain.indexOf('agent_transaction') < 0, plain.join());
    assert.deepStrictEqual(types, plain.concat(['agent_transaction']));
  });
  await askedAndSpent(w, alice, bob, agent);
  await forATask(w, alice, agent);
  await bound(w, alice, agent);
  await stopped(w, alice, agent);
  await notAPayment(w, alice);
  await notOffered(w);
  await endsOne(w, alice, bob);
  await inTime(w, alice, bob, bobName);
  await signsInAgain(w, alice);
  await withPasskey(w, alice);
  await audited(w, agent);
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
