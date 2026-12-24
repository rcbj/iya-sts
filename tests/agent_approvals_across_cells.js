// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvals_across_cells.js
//
// ===========================================================================
// WHAT WAITS IN ANOTHER CELL FOR A PERSON HOMED IN THIS ONE (#3259,
// `common/cell_approvals.ts`), with two cells in one process.
//
// The cell that holds the requests is the real registers, policy, engine and
// portal module. The home cell is a second instance of `CellApprovals` and of
// the portal's handlers, with a list of its own; the channel is JSON.
//
//   A. one list: both cells' rows by their age, the other cell's under a tag
//      that is not its name
//   B. a cell that does not answer, or cannot say, is on the page, and a
//      person nothing names is asked about nowhere
//   C. where the rows may not leave, only how many there are; the person
//      opens that cell's own page, or cannot where the realm refuses it
//   D. a tag of another person, of another realm or of nobody is refused, and
//      a question that is not from the person's home fails
//   E. an answer is decided there: its own policy, the age of the sign-in by
//      its own clock and setting, whoever home says it is
//   F. of two answers at once one counts
//   G. a lost reply is "not known" and is not sent again; one that was never
//      sent is "nothing recorded"
//   H. somebody disabled at home has nothing there
//   I. a notice goes through the person's home, with the agents only where
//      they may leave
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const HttpStatus = w.load('common/http_status');
    const codes = w.load('common/error_codes');
    const people = w.load('common/cell_people');
    const held = w.load('common/cell_approvals');
    const approvals = w.load('common/agent_approvals');
    const portal = w.load('portal/portal_agent_approvals');
    const pages = w.load('portal/web_portal_pages');
    const note = w.note;
    const usersDn = w.alice.slice(w.alice.indexOf(',') + 1);
    const HERE = 'cella';
    const HOME = 'cellb';
    const clone = (value) => JSON.parse(JSON.stringify(value));

    // --- Somebody homed in cellb.
    const settler = function (name) {
      const uid = name + '-' + w.stamp;
      return { uid: uid, dn: 'uid=' + uid + ',' + usersDn,
               uuid: w.load('common/crypto').randomUuid(), disabled: false };
    };
    const olga = settler('olga');
    const idle = settler('idle');
    const homed = [olga, idle];
    const homeOf = (value) => homed.some((one) =>
      one.uid === value || one.uuid === value) ? HOME : '';
    const homesOf = async (realm, asked) =>
      asked.map((one) => homeOf(one.value));
    const register = new people.CellPeople(Object.assign(
      people.CellPeople.defaultDeps(), {
        resident: function (asked) {
          const one = homed.filter((each) =>
            [each.uid, each.uuid].indexOf(asked.value) >= 0)[0];
          return one ? { dn: one.dn, origin: 'test',
            attributes: Object.assign({ uid: [one.uid],
              entryuuid: [one.uuid] }, one.disabled
              ? { pwdaccountlockedtime: ['000001010000Z'] } : {}) } : null;
        },
        groupsOf: () => [],
        release: () => ({ allowed: true, why: '' })
      }));
    let whoIs = 0;
    Object.assign(people.deps, {
      isMulti: () => true, here: () => HERE, homesOf: homesOf,
      call: async function (cell, op, body) {
        whoIs++;
        return clone(register.answer(clone(body), HERE));
      }
    });

    // --- The cell that holds the requests.
    const rules = { release: true, serve: true };
    const sent = [];
    const mailed = [];
    const mail = { send: (message) => mailed.push(message) };
    Object.assign(held.deps, {
      isMulti: () => true, here: () => HERE, peers: () => [HOME],
      homesOf: homesOf,
      release: () => ({ allowed: rules.release, why: 'a>b is not listed' }),
      serve: () => ({ allowed: rules.serve, why: 'the realm refuses' }),
      deliver: (cell, op, body) => sent.push({ cell: cell, op: op,
                                               body: clone(body) }),
      mail: () => mail
    });
    approvals.deps.mail = () => mail;

    // --- The home cell.
    // This process has no key-encryption key to digest under.
    const digest = (text) => require('crypto').createHmac('sha256', 'a key')
      .update(text).digest('base64url');
    const net = { mode: 'up', calls: [] };
    const home = new held.CellApprovals(Object.assign(
      held.CellApprovals.defaultDeps(), {
        isMulti: () => true, here: () => HOME, peers: () => [HERE],
        homesOf: homesOf, mail: () => mail, digest: digest,
        people: () => ({ acted: function () {} }),
        person: (value) => {
          const one = homed.filter((each) =>
            'urn:uuid:' + each.uuid === value)[0];
          return one ? { kind: 'person', username: one.uid } : { kind: 'none' };
        },
        call: async function (cell, op, body, opts) {
          net.calls.push({ op: op, once: !!(opts && opts.once) });
          if (net.mode === 'unsent') {
            throw Object.assign(new Error('refused'), { notSent: true });
          }
          if (net.mode === 'silent') {
            return new Promise(function () {});
          }
          const got = clone(await (op === held.ANSWER_OP
            ? held.opAnswer(clone(body), HOME)
            : held.opWaiting(clone(body), HOME)));
          if (net.mode === 'lost') {
            throw new Error('the reply was lost');
          }
          return got;
        }
      }));
    const own = { id: 'mine', state: 'pending', agentId: 'urn:uuid:x',
      agents: ['urn:uuid:x'], operation: 'read', resource: 'https://home',
      details: [], scopes: [], audiences: [], approval: 'ciba',
      at: '2020-01-01T00:00:00.000Z', expiresAt: '2099-01-01T00:00:00.000Z' };
    const local = { rows: [own] };
    const said = {};
    const administration = w.load('common/agent_administration');
    const homesPolicy = new administration.AgentAdministration(Object.assign(
      administration.AgentAdministration.defaultDeps(), {
        // The home cell has their entries; this process has them not.
        ownership: () => Object.assign({},
          administration.AgentAdministration.defaultDeps().ownership(), {
            identityOf: function (name) {
              const one = homed.filter((each) => each.uid === name)[0];
              return one ? { dn: one.dn, keys: [one.dn.toLowerCase(),
                'urn:uuid:' + one.uuid] } : { dn: '', keys: [] };
            } })
      }));
    const operations = new portal.PortalAgentApprovals(Object.assign(
      portal.PortalAgentApprovals.defaultDeps(), {
        cells: () => home,
        administration: () => homesPolicy,
        approvals: () => ({ waitingFor: () => local.rows, offer: () => null }),
        standing: () => ({ listFor: () => [] })
      })).accountOperations({ BASE: '/account-api', PORTAL: '/portal',
      errorCodes: codes,
      json: function (res, status, body) {
        said.last = { status: status, body: clone(body) };
      },
      refuse: function (res, status, code, errors, extra) {
        said.last = { status: status, code: code,
          body: Object.assign({ errors: errors }, clone(extra || {})) };
      },
      translatorFor: () => ({ text: (key) => key, date: String }) });
    const callerOf = function (who, age) {
      const at = Math.floor(Date.now() / 1000) - (age || 0);
      return { username: who.uid, sub: 'urn:uuid:' + who.uuid,
        clientId: 'sts-user-portal', delegated: false,
        signOn: { id: 's', authTime: at, amr: ['pwd'], acr: '1',
          user: { username: who.uid },
          events: [{ at: at, authTime: at, amr: ['pwd'] }] } };
    };
    const operation = (method) => operations.filter((one) =>
      one.method === method)[0].handler;
    const list = async function (who, query) {
      await operation('GET')({}, { set: function () {} }, callerOf(who),
                             { query: query || {} });
      return said.last;
    };
    const send = async function (who, body, age) {
      await operation('POST')({}, { set: function () {} },
                              callerOf(who, age), { body: body });
      return said.last;
    };

    // --- What waits.
    const agent = w.agent('teller');
    const relationship = await people.run(async function () {
      await people.prepare({ people: [olga.dn] });
      return w.delegate(olga.dn, agent);
    });
    let count = 0;
    const waits = async function (mark) {
      count += 1;
      // Only a request whose session is open is listed.
      const opened = await people.run(async function () {
        await people.prepare({ people: [olga.dn], agents: [agent.urn] });
        return w.load('common/agent_sessions').open({ agentId: agent.urn,
          delegationId: relationship, audience: w.AUDIENCE });
      });
      note(opened.ok === true, 'fixture: a session is open',
           JSON.stringify(opened));
      const asked = { agentId: agent.urn, relationshipId: relationship,
        sessionId: opened.session && opened.session.id, scopes: [w.READ],
        audiences: [w.AUDIENCE], approval: 'ciba', subject: olga.dn,
        risk: 'LOW', refusal: () => null,
        transaction: { transaction_id: 'tx-' + count, actions: ['read'],
          identifier: w.AUDIENCE, details: { reason: mark } } };
      const got = await people.run(async function () {
        await people.prepare({ people: [olga.dn], agents: [agent.urn] });
        return approvals.settle(asked);
      });
      const row = approvals.deps.store.all().filter((one) =>
        one.transaction.transaction_id === 'tx-' + count)[0];
      note(!!row && codes.codeOf(got) === 'STS-AGENT-0492',
        'fixture: a request waits', JSON.stringify(got));
      return row || {};
    };
    const stateOf = (row) => approvals.deps.store.get(row.key).state;

    // --- B, before anything waits; and I.
    whoIs = 0;
    let page = await list(idle);
    note(page.status === HttpStatus.OK && whoIs === 0 &&
      !page.body.elsewhere,
    'B. a person nothing there names: nobody is asked who they are',
    JSON.stringify([whoIs, page]));
    const first = await waits('secret-one');
    note(sent.length === 1 && sent[0].cell === HOME &&
      sent[0].op === held.NOTICE_OP && sent[0].body.agents.length === 1 &&
      sent[0].body.subject === 'urn:uuid:' + olga.uuid && !mailed.length,
    'I. an approver homed elsewhere is told by their home',
    JSON.stringify([sent, mailed]));
    home.opNotice(sent[0].body, HERE);
    note(mailed.length === 1 && mailed[0].username === olga.uid &&
      mailed[0].template === 'agent-approval-waiting' &&
      mailed[0].dedupKey === 'agent-approval:' + first.id,
    'I. which sends the message it sends for its own', JSON.stringify(mailed));
    rules.release = false;
    const second = await waits('secret-two');
    note(sent.length === 2 && !('agents' in sent[1].body),
      'I. without the agents where they may not leave', JSON.stringify(sent));
    home.opNotice(sent[1].body, HERE);
    note(mailed.length === 2 && !!mailed[1].values.agents &&
      mailed[1].values.agents.indexOf('approvals.') < 0 &&
      JSON.stringify(mailed[1]).indexOf(agent.id) < 0,
    'I. and the message says so', JSON.stringify(mailed[1]));
    await held.tell({ id: first.id, agents: [] }, ['alice-' + w.stamp],
      (name) => mailed.push(name));
    note(mailed[2] === 'alice-' + w.stamp && sent.length === 2,
      'I. somebody homed here is told here');

    // --- C.
    page = await list(olga);
    const closed = (page.body.elsewhere || [])[0] || {};
    note(page.body.rows.length === 1 && page.body.rows[0].id === 'mine' &&
      closed.reason === 'withheld' && closed.waiting === 2 &&
      closed.view === true && JSON.stringify(page).indexOf('secret') < 0 &&
      JSON.stringify(page).indexOf(agent.id) < 0,
    'C. what may not leave is a number', JSON.stringify(page));
    const t = { html: (key, values) => key + JSON.stringify(values || ''),
                text: (key) => key, date: String };
    const draw = (view) => pages.render('/portal/agent-approvals', view,
                                        { t: t, query: {} });
    let html = draw(page.body);
    note(html.indexOf('approvals.withheld') >= 0 &&
      html.indexOf('region=' + closed.region) >= 0,
    'C. and the page says why, with the way there', html.slice(0, 1500));
    page = await list(olga, { region: closed.region });
    note(page.status === HttpStatus.OK && page.body.rows.length === 2 &&
      page.body.region === closed.region &&
      page.body.rows.every((row) => row.region === closed.region) &&
      JSON.stringify(page).indexOf('secret-one') >= 0,
    'C. that cell\'s own page shows them', JSON.stringify(page));
    rules.serve = false;
    page = await list(olga);
    note(page.body.elsewhere[0].view === false &&
      draw(page.body).indexOf('approvals.withheldClosed') >= 0,
    'C. where the realm refuses that too, there is no way there');
    page = await list(olga, { region: closed.region });
    const shut = await send(olga, { action: 'approve', id: first.id,
                                    region: closed.region });
    note(page.code === 'STS-CELL-0183' && shut.code === 'STS-CELL-0183' &&
      stateOf(first) === 'pending',
    'C. and neither the page nor an answer', JSON.stringify([page, shut]));
    rules.serve = true;
    rules.release = true;

    // --- A.
    page = await list(olga);
    const region = (page.body.rows[1] || {}).region;
    note(page.body.rows.map((row) => row.id).join() ===
      ['mine', first.id, second.id].join() && !page.body.elsewhere &&
      page.body.paging.total === 3 && !page.body.rows[0].region &&
      region === closed.region && region.length === 22 &&
      JSON.stringify(page).indexOf(HERE) < 0,
    'A. one list by age, with the tag of the cell', JSON.stringify(page));
    html = draw(page.body);
    note(html.split('name="region" value="' + region + '"').length >= 5,
      'A. each answer on the page carries it', html.slice(0, 1500));

    // --- B.
    net.mode = 'silent';
    // The limit's own timer does not keep a process with no server alive.
    const alive = setTimeout(function () {}, 60000);
    page = await list(olga);
    clearTimeout(alive);
    note(page.status === HttpStatus.OK && page.body.rows.length === 1 &&
      page.body.elsewhere[0].reason === 'silent' &&
      draw(page.body).indexOf('approvals.silent') >= 0,
    'B. a cell that does not answer is on the page', JSON.stringify(page));
    net.mode = 'up';
    const asks = people.deps.call;
    people.deps.call = () => Promise.reject(new Error('nobody answers'));
    page = await list(olga);
    people.deps.call = asks;
    note(page.body.elsewhere[0].reason === 'silent',
      'B. and so is one that could not ask who this is',
      JSON.stringify(page));
    page = Object.assign({}, page.body, { rows: [] });
    note(draw(page).indexOf('approvals.empty') < 0,
      'B. a page that does not know never says that nothing waits');
    // The process that is asked has not read what another one stored.
    const synced = held.deps.synced;
    held.deps.synced = async () => false;
    page = await list(olga);
    const early = await send(olga, { action: 'approve', id: first.id,
                                     region: region });
    held.deps.synced = async () => {
      throw new Error('the store does not answer');
    };
    const broken = await list(olga);
    held.deps.synced = synced;
    note(page.body.elsewhere[0].reason === 'silent' &&
      broken.body.elsewhere[0].reason === 'silent' &&
      early.status === HttpStatus.SERVICE_UNAVAILABLE &&
      early.code === 'STS-CELL-0225' && stateOf(first) === 'pending',
    'B. a process that is behind says so, and records no answer',
    JSON.stringify([page, broken, early]));

    // --- D.
    for (const [what, who, tag] of [
      ['another person\'s', idle, region],
      ['one nobody made', olga, 'A'.repeat(22)],
      ['a cell\'s name', olga, HERE]]) {
      net.calls.length = 0;
      const seen = await list(who, { region: tag });
      const tried = await send(who, { action: 'approve', id: first.id,
                                      region: tag });
      note(seen.code === 'STS-CELL-0226' && tried.code === 'STS-CELL-0226' &&
        !net.calls.length && JSON.stringify(tried.body).indexOf('STS-') < 0,
      'D. ' + what + ' is refused', JSON.stringify([seen, tried]));
    }
    const elsewhere = new held.CellApprovals(Object.assign({}, home.deps,
      { currentRealm: () => 'other' }));
    const asker = { subject: 'urn:uuid:' + olga.uuid, username: olga.uid,
                    clientId: '', parties: [], delegated: false };
    note((await elsewhere.view(asker, region, 1)).code === 'STS-CELL-0226',
      'D. so is one of another realm');
    const body = { realm: 'default', subject: 'urn:uuid:' + olga.uuid,
      username: olga.uid, clientId: 'sts-user-portal', parties: [],
      delegated: false };
    const fails = async function (fn) {
      try {
        await fn();
      } catch (e) {
        return String(e.message);
      }
      return '';
    };
    const bob = w.agents.person(w.bob).subject;
    note(await fails(() => held.opWaiting(body, 'cellc')) &&
      await fails(() => held.opWaiting(Object.assign({}, body,
        { subject: bob }), HOME)) &&
      await fails(() => held.opWaiting(Object.assign({}, body,
        { realm: 'no-such-realm' }), HOME)) &&
      await fails(() => held.opAnswer(Object.assign({ asked: {
        action: 'approve', id: first.id } }, body), 'cellc')) &&
      await fails(() => held.opAnswer(Object.assign({ asked: {
        action: 'other', id: first.id } }, body), HOME)) &&
      stateOf(first) === 'pending',
    'D. only the person\'s home may ask, and only what there is to ask');
    const named = await held.opWaiting(Object.assign({}, body,
      { subject: 'urn:uuid:' + idle.uuid }), HOME);
    note(named.total === 0 && named.rows.length === 0,
      'D. the name that is sent opens nobody\'s list', JSON.stringify(named));

    // --- E.
    const approve = { action: 'approve', id: first.id, region: region };
    let got = await send(olga, approve, 4000);
    note(got.code === 'STS-AGENT-0503' && got.body.stepUp &&
      got.body.stepUp.prompt === 'login' && stateOf(first) === 'pending',
    'E. an old sign-in is asked for again', JSON.stringify(got));
    const direct = (at) => held.opAnswer(Object.assign({}, body, { asked: {
      action: 'approve', id: first.id, amr: ['pwd'],
      signIn: { at: at, classes: ['phr'], limit: 99999999 } } }), HOME);
    const nowS = Math.floor(Date.now() / 1000);
    for (const [what, at] of [['old', nowS - 4000],
      ['one to come', nowS + 4000], ['of no time', null]]) {
      got = await direct(at);
      note(got.ok === false && got.code === 'STS-AGENT-0503',
        'E. whatever limit home names, a sign-in ' + what + ' will not do',
        JSON.stringify(got));
    }
    const agentsOwn = await held.opAnswer(Object.assign({}, body, {
      clientId: agent.client, asked: { action: 'approve', id: first.id,
        amr: [], signIn: { at: nowS, classes: [] } } }), HOME);
    note(agentsOwn.code === 'STS-AGENT-0504' && stateOf(first) === 'pending',
      'E. nor an agent\'s own client', JSON.stringify(agentsOwn));
    net.calls.length = 0;
    got = await send(olga, approve);
    note(got.status === HttpStatus.OK && stateOf(first) === 'approved' &&
      net.calls.length === 1 && net.calls[0].once === true &&
      approvals.deps.store.get(first.key).answeredBy === olga.uid,
    'E. a recent one approves it there', JSON.stringify([got, net.calls]));
    got = await send(olga, approve);
    note(got.status === HttpStatus.BAD_REQUEST &&
      got.code === 'STS-AGENT-0499' && stateOf(first) === 'approved',
    'E. once: it is not theirs to approve again', JSON.stringify(got));
    got = await send(olga, { action: 'deny', id: first.id, region: region });
    note(got.status === HttpStatus.OK && stateOf(first) === 'cancelled',
      'E. and it is taken back there', JSON.stringify(got));

    // --- F.
    const both = await Promise.all([true, false].map((yes) =>
      home.answer(asker, region, { action: yes ? 'approve' : 'deny',
        id: second.id, endSession: false, repeat: null, amr: ['pwd'],
        signIn: { at: nowS, classes: [] } })));
    note(both.filter((one) => one.ok).length === 1,
      'F. two answers at once: one counts', JSON.stringify(both));

    // --- G.
    const third = await waits('secret-three');
    net.calls.length = 0;
    net.mode = 'lost';
    got = await send(olga, { action: 'approve', id: third.id,
                             region: region });
    note(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
      got.code === 'STS-CELL-0224' && net.calls.length === 1 &&
      got.body.messages[0].key === 'portalAgents.approvals.notKnown' &&
      stateOf(third) === 'approved',
    'G. a lost reply is "not known", and nothing is sent again',
    JSON.stringify([got, net.calls]));
    net.mode = 'up';
    page = await list(olga);
    note(page.body.rows.some((row) => row.id === third.id &&
      row.state === 'approved'), 'G. the list says what became of it',
    JSON.stringify(page));
    const fourth = await waits('secret-four');
    net.calls.length = 0;
    net.mode = 'unsent';
    got = await send(olga, { action: 'approve', id: fourth.id,
                             region: region });
    note(got.code === 'STS-CELL-0225' && net.calls.length === 1 &&
      stateOf(fourth) === 'pending',
    'G. one that was never sent says that nothing was recorded',
    JSON.stringify(got));
    net.mode = 'up';

    // --- H.
    olga.disabled = true;
    page = await list(olga);
    got = await send(olga, { action: 'approve', id: fourth.id,
                             region: region });
    note(page.body.rows.length === 1 && !page.body.elsewhere &&
      got.status !== HttpStatus.OK && stateOf(fourth) === 'pending',
    'H. disabled at home, they have nothing there and answer nothing',
    JSON.stringify([page, got]));
  });
}

module.exports = {
  name: 'agent_approvals_across_cells',
  describe: 'a request held in another cell is listed and answered through ' +
            'the person\'s home (#3259)',
  run: kit.child(main, 'agent-approvals-across', 40)
};
