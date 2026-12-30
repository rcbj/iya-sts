// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_portal_approval.js
//
// ===========================================================================
// THE PERSON'S ANSWER ON THE PORTAL (#3028, section 12), in process.
//
// The real `POST /account-api/agent-approvals` handler, step-up assessment,
// directory and access-control policy. The engine is the real one for who may
// answer, and records what it was asked for the rest.
//
//   A  an agent's token is refused, whoever its subject is, and so is a
//      person who was not asked
//   B  an approval needs a recent sign-in, and a phishing-resistant one
//      where the delegation says webauthn; a denial needs neither
//   C  the engine's refusal is answered as one, with no code in it
//   D  how an approval may be repeated, as the form sent it
//   E  the page draws that choice, and what still repeats
//   F  a person revokes what repeats, and only their own
//   G  a denial that ends the session as well
//   H  only the policy changes, and nobody may do any of it
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const portal = require('../portal/portal_agent_approvals');
const fixtures = require('./tools/agent_authz_world');
const PortalPages = require('../portal/web_portal_pages');

const log = require('bunyan').createLogger({ name: 'agent_portal_approval',
  level: process.env.LOG_LEVEL || 'info' });

const NOW = Math.floor(Date.now() / 1000);

// A person who approves, an agent of theirs and its client: `run()`.
const real = {};
let engines = 0;

function signOn(methods, age) {
  log.debug('Entering signOn().');
  const at = NOW - (age || 0);
  log.debug('Leaving signOn().');
  return { id: 's', authTime: at, amr: methods, acr: '1',
           user: { username: 'alice' },
           events: [{ at: at, authTime: at, amr: methods }] };
}

function standingRow(id, state) {
  log.debug('Entering standingRow().');
  log.debug('Leaving standingRow().');
  return { id: id, state: state, agentId: 'urn:uuid:b',
    relationshipId: 'rel', operation: 'delete',
    resource: 'https://a.example/r', scopes: ['s'], audiences: ['a'],
    limits: [{ name: 'reason', value: '<i>old', limit: 'exact' }],
    chosenBy: 'alice', runs: 3, maxRuns: 100,
    at: new Date().toISOString(), endsAt: new Date().toISOString() };
}

function draw(view) {
  log.debug('Entering draw().');
  const t = {
    html: function (key, values) {
      return key + (values && values.value ? '=' + String(values.value)
        .replace(/</g, '&lt;') : '');
    },
    text: function (key) {
      return key;
    },
    date: function (ms) {
      return String(ms);
    }
  };
  log.debug('Leaving draw().');
  return PortalPages.render('/portal/agent-approvals', view,
    { t: t, query: {} });
}

async function repeated(t) {
  log.debug('Entering repeated().');
  const w = world('ciba');
  w.result = { ok: true, state: 'approved', standing: { maxRuns: 7,
    endsAt: new Date().toISOString() } };
  let sent = await w.send('approve', {}, { standing: 'yes', days: '30',
    runs: '7', limits: ['exact:reason', 'up-to:size'] });
  t.equal(JSON.stringify([sent.status, w.answers[0].facts.standing]),
    JSON.stringify([200, { days: 30, runs: 7,
      limits: ['exact:reason', 'up-to:size'] }]),
    'D. an approval says how it may be repeated');
  await w.send('approve', {}, { days: '30', runs: '7' });
  t.equal(w.answers[0].facts.standing, null,
    'D. and is for once where that is not ticked');
  await w.send('approve', {}, { standing: 'yes', days: '1e2', runs: '' });
  t.equal(JSON.stringify(w.answers[0].facts.standing),
    JSON.stringify({ days: '1e2' }),
    'D. what is no whole number is left to be refused');
  const page = await w.page();
  t.check(page.rows[0].repeat && page.standing.length === 1 &&
    page.standing[0].id === 'st-1' && page.standingTotal === 1,
  'E. the page lists what still repeats', JSON.stringify(page));
  t.equal(page.rows[0].agents.map(function (one) {
    return one.id;
  }).join(), 'urn:uuid:a,urn:uuid:b',
  'E. and whom each request came through, the one that acts first');
  let html = draw(page);
  t.check(html.indexOf('name="standing"') >= 0 &&
    html.indexOf('value="up-to:size"') >= 0 &&
    html.indexOf('value="up-to:reason"') < 0 &&
    html.indexOf('value="any:reason"') >= 0 &&
    html.indexOf('data-id="st-1"') >= 0 &&
    html.indexOf('data-act="revoke"') >= 0 && html.indexOf('<i>old') < 0,
  'E. draws the choice, a ceiling only on a number, and what an agent sent ' +
    'escaped', html);
  w.offer = null;
  html = draw(await w.page());
  t.check(html.indexOf('name="standing"') < 0 &&
    html.indexOf('data-act="approve"') >= 0,
  'E. and no choice where the policy allows none', html);
  sent = await w.send('revoke', {}, { id: 'st-1' });
  t.check(sent.status === HttpStatus.OK &&
    w.revoked[0].join() === 'st-1,alice' &&
    !w.answers.length, 'F. a person revokes their own',
  JSON.stringify([sent, w.revoked]));
  w.revoked.length = 0;
  sent = await w.send('revoke', {}, { id: 'st-9' });
  t.check(sent.status === HttpStatus.BAD_REQUEST &&
      sent.code === 'STS-AGENT-0206' &&
    !w.revoked.length, 'F. and not one that is not theirs',
  JSON.stringify(sent));
  sent = await w.send('revoke', { clientId: real.agent.client },
                      { id: 'st-1' });
  t.check(sent.code === 'STS-AGENT-0521' && !w.revoked.length,
    'F. nor may an agent', JSON.stringify(sent));
  log.debug('Leaving repeated().');
}

// The engine over one request that waits for `alice`, whom the register
// names.
function engineOf(policy) {
  log.debug('Entering engineOf().');
  const Approvals = require('../common/agent_approvals').constructor;
  const store = Approvals.localStore();
  // An answer is claimed by the request's key, in the whole process.
  engines += 1;
  const key = 'portal-request-' + engines;
  store.put(key, { key: key, id: 'r', hash: 'h', state: 'pending',
    agentId: real.agent.urn, relationshipId: 'rel', sessionId: 'session-1',
    agents: [real.agent.urn], asked: ['alice'], widened: false,
    person: 'alice', group: '',
    approval: policy, scopes: [], audiences: [], transaction: {
      transaction_id: 'x', actions: ['delete'],
      identifier: 'https://a.example/r' }, askedAt: Date.now(),
    expiresAt: Date.now() + 600000 });
  const made = { ran: [], audits: [], kind: policy, session: { id: 'session-1',
    delegationId: 'rel', agentId: real.agent.id, live: true,
    endedAt: '' } };
  made.book = new Approvals({ store: store, approvers: {
    agents: function () {
      return ['urn:uuid:one'];
    },
    nameOf: function () {
      return '';
    },
    of: function () {
      return { person: 'alice', group: '' };
    },
    available: function () {
      return true;
    }
  }, subjectOf: function (who) {
    // `alice` has no entry: her name and her subject are one person's.
    return who === 'alice' || who === 'urn:uuid:a' ? 'urn:uuid:a' : '';
  }, sessions: function () {
    return { get: function () {
      return { ok: true, session: made.session };
    }, terminate: function (id) {
      made.ran.push(id);
      return { ok: true, session: { live: false } };
    } };
  }, audit: function () {
    return { record: function (row) {
      made.audits.push(row);
    } };
  }, ended: function () {
    return null;
  }, kindOf: function () {
    return made.kind;
  }, standing: function () {
    return { withdrawn: function () {
      return Promise.resolve();
    } };
  } });
  log.debug('Leaving engineOf().');
  return made;
}

function world(policy) {
  log.debug('Entering world().');
  const w = { answers: [], engine: engineOf(policy),
              result: { ok: true, state: 'approved' }, sent: null,
              headers: {}, offer: { days: 90, runs: 100, choose: true },
              row: { id: 'r', state: 'pending', agentId: 'urn:uuid:b',
                     agents: ['urn:uuid:a', 'urn:uuid:b'],
                     operation: 'delete', resource: 'https://a.example/r',
                     details: [{ name: 'reason', value: '<i>old' },
                               { name: 'size', value: '40' }],
                     approvers: [], scopes: [], audiences: [],
                     expiresAt: new Date().toISOString() },
              standing: [standingRow('st-1', 'active'),
                         standingRow('st-2', 'revoked')], revoked: [] };
  const deps = Object.assign(portal.PortalAgentApprovals.defaultDeps(), {
    approvals: function () {
      return {
        requestFor: function (id, who) {
          return w.engine.book.requestFor(id, who);
        },
        refusalOf: function (id, who, act, signIn) {
          return w.engine.book.refusalOf(id, who, act, signIn);
        },
        answer: function (id, who, approve, facts) {
          w.answers.push({ id: id, who: who, approve: approve,
                           facts: facts });
          return Promise.resolve(w.result);
        },
        waitingFor: function () {
          if (w.unread) {
            throw new Error('the directory cannot be read');
          }
          return [w.row];
        },
        offer: function () {
          return w.offer;
        }
      };
    },
    standing: function () {
      return {
        listFor: function (who) {
          return who === 'alice' ? w.standing : [];
        },
        relationsTo: function (id, who) {
          return who === 'alice' && id !== 'st-9' ? ['giver'] : [];
        },
        revoke: function (id, who) {
          w.revoked.push([id, who]);
          return Promise.resolve(id ? { ok: true } : errorCodes.mark(
            { ok: false, errors: ['None.'] }, 'STS-AGENT-0206'));
        }
      };
    }
  });
  const ctx = {
    BASE: '/account-api', PORTAL: '/portal', errorCodes: errorCodes,
    json: function (_res, status, body) {
      w.sent = { status: status, body: body };
    },
    refuse: function (_res, status, code, errors, extra) {
      w.sent = { status: status, code: code,
                 body: Object.assign({ errors: errors }, extra || {}) };
    },
    translatorFor: function () {
      return { text: function (key) {
        return key;
      }, date: String };
    }
  };
  const operations = new portal.PortalAgentApprovals(deps)
    .accountOperations(ctx);
  const operation = operations.filter(function (one) {
    return one.method === 'POST';
  })[0];
  w.page = async function () {
    await operations[0].handler({}, { set: function (name, value) {
      w.headers[name] = value;
    } }, { username: 'alice' },
      { query: {} });
    return w.sent.body;
  };
  w.send = async function (action, caller, body) {
    w.sent = null;
    w.answers.length = 0;
    await operation.handler({}, { set: function (name, value) {
      w.headers[name] = value;
    } }, Object.assign({ username: 'alice', sub: 'urn:uuid:a',
      clientId: 'sts-user-portal', delegated: false,
      signOn: signOn(['pwd']) }, caller || {}),
    { body: Object.assign({ action: action, id: 'r' }, body || {}) });
    return w.sent;
  };
  log.debug('Leaving world().');
  return w;
}

// A denial that ends the session as well.
async function ending(t) {
  log.debug('Entering ending().');
  const w = world('ciba');
  w.result = { ok: true, state: 'denied', sessionEnded: true };
  let sent = await w.send('deny', {}, { endSession: 'yes' });
  t.check(sent.status === HttpStatus.OK && w.answers[0].approve === false &&
    w.answers[0].facts.endSession === true &&
    sent.body.sessionEnded === true && sent.body.message ===
    'portalAgents.approvals.deniedAndEnded', 'G. a denial may end the ' +
    'session, and says that it did', JSON.stringify(sent));
  w.result = { ok: true, state: 'denied', sessionEnded: false };
  sent = await w.send('deny', {}, { endSession: 'yes' });
  t.check(sent.status === HttpStatus.OK && sent.body.sessionEnded === false &&
    sent.body.message === 'portalAgents.approvals.deniedNotEnded',
  'G. or that it could not', JSON.stringify(sent));
  w.result = { ok: true, state: 'denied' };
  sent = await w.send('deny');
  t.check(w.answers[0].facts.endSession === false &&
    !('sessionEnded' in sent.body), 'G. and a plain one says nothing of it',
  JSON.stringify(sent));
  for (const action of ['approve', 'revoke']) {
    sent = await w.send(action, {}, { endSession: 'yes' });
    t.check(sent.status === HttpStatus.BAD_REQUEST &&
      sent.code === 'STS-AGENT-0517' &&
      !w.answers.length && !w.revoked.length,
    'G. it goes with nothing else: ' + action, JSON.stringify(sent));
  }
  log.debug('Leaving ending().');
}

// The real engine and the real policy: what a denial may stop.
async function stopping(t) {
  log.debug('Entering stopping().');
  const who = require('../common/agent_administration').fromPortal({
    username: 'alice', sub: 'urn:uuid:a', clientId: 'sts-user-portal',
    delegated: false });
  const deny = async function (change, caller) {
    log.debug('Entering deny().');
    const made = engineOf('ciba');
    Object.assign(made.session, change);
    made.said = await made.book.answer('r', 'alice', false,
      { endSession: true, caller: caller });
    log.debug('Leaving deny().');
    return made;
  };
  const good = await deny({}, who);
  t.check(good.said.sessionEnded === true && good.ran.length === 1,
    'G. the policy lets who denied end the session of the request',
    JSON.stringify([good.said, good.audits]));
  for (const [what, change, caller] of [
    ['another delegation\'s', { delegationId: 'other' }, who],
    ['another agent\'s', { agentId: 'other' }, who],
    ['one for a caller nobody described', {}, undefined]]) {
    const got = await deny(change, caller);
    t.check(got.said.state === 'denied' && got.said.sessionEnded === false &&
      !got.ran.length, 'G. and not ' + what, JSON.stringify(got.said));
  }
  const made = engineOf('ciba');
  await made.book.answer('r', 'alice', true, {});
  t.equal(made.book.refusalOf('r', who, 'deny'), null,
    'G. what was approved can be taken back');
  await made.book.answer('r', 'alice', false, {});
  t.equal(errorCodes.codeOf(made.book.refusalOf('r', who, 'deny')),
    'STS-AGENT-0500', 'G. once, and is then answered');
  log.debug('Leaving stopping().');
}

// The realm's own access-control policy, and nothing else, is changed.
async function policyOnly(t, k) {
  log.debug('Entering policyOnly().');
  const w = world('ciba');
  const write = function (permits) {
    log.debug('Entering write().');
    const built = k.templates.build('access-control',
      { permitAgentAdministration: permits }, { name: 'access-control' });
    fixtures.must(k.store.write('access-control',
      k.xml.writePolicy(built.policy), { enabled: true, isRoot: false }),
    'access-control');
    log.debug('Leaving write().');
  };
  write('no');
  for (const action of ['approve', 'deny', 'revoke']) {
    const sent = await w.send(action, {}, action === 'revoke'
      ? { id: 'st-1' } : {});
    t.check(sent.status !== HttpStatus.OK && !w.answers.length &&
      !w.revoked.length,
      'H. nobody may ' + action + ' where the policy says so',
      JSON.stringify(sent));
  }
  await w.page();
  t.check(w.sent.status === HttpStatus.FORBIDDEN, 'H. nor see what waits',
          JSON.stringify(w.sent));
  write('yes');
  t.equal((await w.send('approve')).status, HttpStatus.OK,
    'H. and with the policy put back they may');
  log.debug('Leaving policyOnly().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = fixtures.registers();
  await fixtures.inRealm(k, 'portalappr', async function () {
    const alice = fixtures.person(k, 'alice');
    fixtures.person(k, 'mallory');
    real.agent = fixtures.agent(k, alice);
    await answers(t);
    await stopping(t);
    await policyOnly(t, k);
  });
  log.debug('Leaving run().');
}

async function answers(t) {
  log.debug('Entering answers().');
  let w = world('ciba');
  const ok = await w.send('approve');
  t.check(ok.status === HttpStatus.OK && w.answers.length === 1 &&
    w.answers[0].who === 'alice' && w.answers[0].approve === true &&
    w.answers[0].facts.amr.join() === 'pwd',
  'B. a recent sign-in approves, and what it proved is recorded',
  JSON.stringify([ok, w.answers]));
  for (const action of ['approve', 'deny']) {
    const refused = async function (caller, code, what) {
      log.debug('Entering refused().');
      const sent = await w.send(action, caller);
      t.check(!w.answers.length && sent.code === code, 'A. ' + what +
        ' (' + action + ')', JSON.stringify(sent));
      log.debug('Leaving refused().');
      return sent;
    };
    const said = await refused({ clientId: real.agent.client },
      'STS-AGENT-0504', 'an agent\'s own client is refused');
    t.equal(said.status, HttpStatus.FORBIDDEN,
      'A. as forbidden (' + action + ')');
    await refused({ delegated: true }, 'STS-AGENT-0504',
                  'so is a token issued through a delegation');
    await refused({ claims: { act: { sub: real.agent.urn } } },
      'STS-AGENT-0504', 'and one that names an actor');
    const other = await refused({ username: 'mallory' },
      'STS-AGENT-0499', 'and somebody who was not asked');
    t.equal(other.status, HttpStatus.BAD_REQUEST,
      'A. who is told of no request (' + action + ')');
    const agents = require('../common/agents');
    const kept = agents.actorIsAgent;
    agents.actorIsAgent = function () {
      throw new Error('unreadable');
    };
    try {
      const later = await refused({}, 'STS-AGENT-0519',
        'and anybody while the register cannot be read');
      t.equal(later.status, HttpStatus.SERVICE_UNAVAILABLE,
        'A. which is a fault, and asked again (' + action + ')');
    } finally {
      agents.actorIsAgent = kept;
    }
  }
  let sent = await w.send('approve', { signOn: signOn(['pwd'], 4000) });
  t.check(sent.code === 'STS-AGENT-0503' && !w.answers.length &&
    sent.body.stepUp.prompt === 'login' && sent.body.stepUp.maxAge === 300,
  'B. an old sign-in is asked to sign in again', JSON.stringify(sent));
  sent = await w.send('approve', { signOn: null });
  t.equal(sent.code, 'STS-AGENT-0503', 'B. and so is no session at all');
  sent = await w.send('deny', { signOn: signOn(['pwd'], 4000) });
  t.check(sent.status === HttpStatus.OK && w.answers[0].approve === false,
    'B. a denial does not need one', JSON.stringify(sent));
  await ending(t);
  w = world('webauthn');
  for (const methods of [['pwd'], ['pwd', 'otp', 'mfa']]) {
    sent = await w.send('approve', { signOn: signOn(methods) });
    t.check(sent.code === 'STS-AGENT-0503' && !w.answers.length &&
      sent.body.stepUp.acrValues === 'phr',
    'B. webauthn refuses ' + methods.join(' and '), JSON.stringify(sent));
  }
  sent = await w.send('deny');
  t.equal(sent.status, HttpStatus.OK, 'B. and still lets a password deny');
  w = world('ciba');
  w.engine.kind = 'webauthn';
  sent = await w.send('approve');
  t.check(sent.code === 'STS-AGENT-0503' && !w.answers.length &&
    sent.body.stepUp.acrValues === 'phr',
  'B. so does a request made before the delegation asked for webauthn',
  JSON.stringify(sent));
  w.engine.kind = '';
  sent = await w.send('approve');
  t.check(sent.code === 'STS-AGENT-0746' && !w.answers.length &&
    sent.status === HttpStatus.SERVICE_UNAVAILABLE &&
    w.headers['Retry-After'] &&
    JSON.stringify(sent.body).indexOf('STS-') < 0,
  'B. and none is taken for a delegation nobody can read',
  JSON.stringify(sent));
  w = world('ciba');
  w.unread = true;
  await w.page();
  t.check(w.sent.code === 'STS-AGENT-0746' &&
    w.sent.status === HttpStatus.SERVICE_UNAVAILABLE &&
    !w.sent.body.rows && w.headers['Retry-After'],
  'C. a list that cannot be read is not an empty one',
  JSON.stringify(w.sent));
  w = world('ciba');
  w.result = errorCodes.mark({ ok: false, errors: ['Gone.'] },
    'STS-AGENT-0500');
  sent = await w.send('approve');
  t.check(sent.status === HttpStatus.BAD_REQUEST &&
    sent.code === 'STS-AGENT-0500' &&
    JSON.stringify(sent.body).indexOf('STS-') < 0,
  'C. the engine\'s refusal is the answer', JSON.stringify(sent));
  w.result = errorCodes.mark({ ok: false, errors: ['Again.'] },
    'STS-AGENT-0501');
  sent = await w.send('approve');
  t.check(sent.status === HttpStatus.SERVICE_UNAVAILABLE &&
    !!w.headers['Retry-After'],
    'C. a store that cannot be asked is a 503', JSON.stringify(sent));
  await repeated(t);
  log.debug('Leaving answers().');
}

module.exports = {
  name: 'agent_portal_approval',
  describe: 'who may answer an agent\'s transaction on the portal, and the ' +
            'sign-in an approval needs (#3028)',
  run: run
};
