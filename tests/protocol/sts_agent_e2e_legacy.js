// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_legacy.js
//
// ===========================================================================
// USE CASE 9 OF THE AGENT WHITE PAPER (14.9), END TO END (#3028): an agent
// reaches back ends that are older than OAuth, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// Three back ends stand behind a bus: one takes a SAML 2.0 assertion, two a
// Kerberos ticket, and none takes a token (`companion/agent_backends.js`).
// In front of each is a bridge, an MCP service and an agent of its own, with a
// delegation below the gateway's. It asks the realm for what its back end
// takes, over WS-Trust's `ActAs` or by a token exchange, and for a ticket by
// each of the two (`companion/agent_bridge.js`).
//
//   1 to 5   the paper's steps, by its numbers, for each back end
//   the ticket   opened with the back end's key: whom the realm wrote in it
//   A        what each back end refuses: a token, nothing, another's
//   B        a tool nobody was given
//   C        one policy refuses for every kind of credential
//   D        the bus, a back end, and a grant that end
//
// No gateway asks for such a credential itself, which the kit proves.
//
// A service, a tool and a person are this file's words. `local: true`. Each
// gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const kit = require('./agent_job_kit.js');
const wire = require('./krb5_wire.js');
const kpac = require('../../kerberos/krb5_pac.js');
const e2e = require('./agent_e2e_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_legacy',
  level: process.env.LOG_LEVEL || 'info' });

const POLICY = 'agent-authorization';
const PAY = 'Pay the contractor.';
// Each bridge: what it is in front of, and what is asked and found there.
const KINDS = {
  saml: { kind: 'saml', bridge: 'payroll', backend: 'ledger',
    tool: 'payroll-read',
    ask: 'Summarize this week\'s payroll.', found: 'One late timesheet.',
    what: 'a SAML 2.0 assertion, over WS-Trust' },
  kerberos: { kind: 'kerberos', bridge: 'timesheets', backend: 'roster',
    tool: 'timesheets-read', ask: 'Who worked on Sunday?',
    found: 'Priya worked on Sunday.',
    what: 'a Kerberos ticket, by a token exchange' },
  'kerberos over WS-Trust': { kind: 'kerberos', over: 'ws-trust',
    bridge: 'holidays', backend: 'calendar', tool: 'holidays-read',
    ask: 'Who is away on Monday?', found: 'Maria is away on Monday.',
    what: 'a Kerberos ticket, over WS-Trust' }
};
const ALL = Object.keys(KINDS).map(function (name) {
  return KINDS[name];
});

function each(member) {
  log.debug('Entering each(). ' + member);
  log.debug('Leaving each().');
  return ALL.map(function (kind) {
    return kind[member];
  });
}

function bridging(kind, more) {
  log.debug('Entering bridging(). ' + kind.bridge);
  log.debug('Leaving bridging().');
  return { name: kind.bridge, tools: [{ name: kind.tool,
    description: 'Reads ' + kind.bridge + '.', scope: 'work.read',
    operation: 'work.read', collection: 'rows', backend: kind.backend }]
    .concat(more || []) };
}

const WORLD = {
  people: ['alice'],
  agents: ['assistant'].concat(each('bridge')),
  // `refusals()` takes a token of the realm's as a client that is no party
  // to the scenario: the gateway's second application.
  gatewayApi: true,
  classes: ['work.read=read', 'pay=reversible'],
  backends: ALL.map(function (kind) {
    return { name: kind.backend, kind: kind.kind, over: kind.over,
             records: { rows: [{ id: '1', text: kind.found }],
                        payments: [] } };
  }),
  services: [bridging(KINDS.saml, { name: 'payroll-pay',
    description: 'Pays somebody.', scope: 'work.read', operation: 'pay',
    effect: 'append', collection: 'payments', backend: 'ledger' })].concat(
    ALL.slice(1).map(function (kind) {
      return bridging(kind);
    })),
  rules: [{ when: PAY, calls: [{ tool: 'payroll-pay',
    arguments: { to: 'contractor' } }], say: '{results}' }].concat(
    Object.keys(KINDS).map(function (name) {
      return { when: KINDS[name].ask, calls: [{ tool: KINDS[name].tool,
        arguments: {} }], say: 'I read: {results}' };
    }))
};

function told(value) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(value).slice(0, 1800);
}

function ask(s, kind, more) {
  log.debug('Entering ask(). ' + kind.bridge);
  log.debug('Leaving ask().');
  return s.ask('assistant', Object.assign({ person: 'alice',
    message: kind.ask, services: [kind.bridge] }, more || {}));
}

// Nothing was read, whoever stopped it.
async function stopped(s, kind, said, what) {
  log.debug('Entering stopped(). ' + what);
  const rows = await s.reached('backend:' + kind.backend);
  s.check(what, function () {
    assert.ok(String(said.answer).indexOf(kind.found) < 0, told(said));
    assert.ok(rows.every(function (row) {
      return !row.ok;
    }), told(rows));
  });
  log.debug('Leaving stopped().');
  return rows;
}

// The ticket's own words, read with the back end's key.
async function opened(s, kind, row) {
  log.debug('Entering opened().');
  const keys = {};
  wire.readKeytab(Buffer.from(s.backends[kind.backend].keytab, 'base64'))
    .forEach(function (one) {
      keys[one.etype] = one.key;
    });
  const ticket = wire.msgs.readTicket(Buffer.from(row.ticket, 'base64'));
  const etype = ticket.encPart.etype;
  const part = wire.msgs.readEncTicketPart(await wire.kcrypto
    .etypeById(etype).decrypt(keys[etype],
      wire.kcrypto.KEY_USAGE.KDC_REP_TICKET, ticket.encPart.cipher));
  const pacs = kpac.findPacs(part.authorizationData || []);
  assert.strictEqual(pacs.length, 1, 'a ticket has one PAC');
  const info = kpac.bufferOfType(kpac.parsePac(pacs[0].bytes),
                                 kpac.TYPE.DELEGATION_INFO);
  log.debug('Leaving opened().');
  return { client: part.cname.name.join('/'),
           delegation: info && info.parsed };
}

async function through(s, name) {
  log.debug('Entering through(). ' + name);
  const kind = KINDS[name];
  const said = await ask(s, kind);
  const at = s.serviceOf(kind.tool).party;
  const called = await s.ran(kind.tool);
  s.check(name + ': the agent answered with what the back end has',
    function () {
      assert.ok(called, told(said));
      assert.ok(said.answer.indexOf(kind.found) >= 0, told(said));
    });
  const acting = s.acting('assistant');
  const facts = { person: 'alice', tool: kind.tool, outcome: 'done' };
  await s.step({ number: '1, ' + name, say: 'The agent called ' + kind.tool +
    ' for Alice. The bridge in front of the old system received a token ' +
    'that names both.',
  facts: Object.assign({ agents: acting, audience: kind.bridge,
    delegation: s.grants.assistant.onward }, facts),
  token: 'received', received: { at: at },
  audit: { action: 'agent.session.opened',
           session: called.claims.sessionId } });
  const at2 = 'backend:' + kind.backend;
  // A SAML assertion's delegates are agents. A gateway that is only an
  // application is named in a token's `act` by its client, and is no
  // delegate (rcbj, 2026-12-28); registered as an agent too, it is one.
  const delegates = acting.filter(function (one) {
    return !s.agents[one].standsIn;
  });
  const out = await s.step({ number: '2 and 3, ' + name, say: 'The bridge ' +
    'asked Iya-STS for ' + kind.what + '. What it got names Alice as the ' +
    'person' + (kind.kind === 'saml' ? ' and every agent as a delegate.' : '.'),
  facts: Object.assign({ audience: kind.backend }, facts,
    kind.kind === 'saml' ? { agents: [kind.bridge].concat(delegates) } : {}),
  token: { none: 'It is no token. Step 5 shows what the ' +
    'back end read in it.' },
  received: { at: at2 },
  audit: { action: 'agent.session.opened', agent: kind.bridge,
           delegation: s.grants[kind.bridge].id } });
  const bus = (await s.reached('bus')).pop();
  await s.step({ number: '4, ' + name, say: 'The bridge called the back end ' +
    'through the bus, which added nothing of its own.',
  facts: { outcome: 'done' }, page: { none: 'No person acts at this step.' },
  token: { none: 'The bus reads no credential.' }, received: { at: 'bus' },
  audit: { none: 'Iya-STS is not asked by the bus.' } });
  s.check(name + ': nobody\'s password or secret went with it', function () {
    assert.deepStrictEqual(bus.holds, [], told(bus));
    assert.deepStrictEqual(out.row.holds, [], told(out.row));
  });
  await s.step({ number: '5, ' + name, say: 'The back end took the ' +
    'credential it has always taken, and saw Alice, and no account that ' +
    'may do everything.',
  facts: Object.assign({ audience: kind.backend }, facts),
  page: { none: 'No person acts at this step.' },
  token: { none: 'The back end knows no token.' },
  received: { at: at2, arguments: {} },
  audit: { none: 'The back end keeps its own log.' } });
  log.debug('Leaving through().');
  return out.row;
}

// A message to a back end as anybody could send one.
async function straight(s, name, headers, body) {
  log.debug('Entering straight(). ' + name);
  const r = await fetch(s.lab + '/bus/' + name, { method: 'POST',
    headers: Object.assign({ 'Content-Type': 'application/soap+xml' },
                           headers), body: body });
  const row = (await s.reached('backend:' + name)).pop();
  log.debug('Leaving straight(). ' + r.status);
  return { status: r.status, why: row.why };
}

function message(operation, security) {
  log.debug('Entering message().');
  log.debug('Leaving message().');
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">' +
    '<s:Header>' + (security || '') + '</s:Header><s:Body><b:Call ' +
    'xmlns:b="urn:iya:companion:back-end" operation="' + operation + '"/>' +
    '</s:Body></s:Envelope>';
}

async function refusals(s) {
  log.debug('Entering refusals().');
  // A good token of the realm's, and nobody's secret.
  await kit.admin(s.base, '/applications/add', { application: s.gatewayApi,
    attribute: 'oauthGrantType', value: 'client_credentials' });
  const got = await s.token(s.gatewayApi, { scope: '',
    grant_type: 'client_credentials' });
  const token = got.json.access_token;
  assert.ok(token, got.text.slice(0, 300));
  const said = {};
  for (const name of Object.keys(KINDS)) {
    const kind = KINDS[name];
    const none = await straight(s, kind.backend, {}, message(kind.tool));
    const bearer = await straight(s, kind.backend, { Authorization:
      'Bearer ' + token }, message(kind.tool, '<x>' + token + '</x>'));
    said[name] = [none.status, none.why, bearer.status, bearer.why].join(' ');
  }
  s.check('A: neither back end takes a token, or nobody', function () {
    assert.deepStrictEqual(said, { saml: '403 no-assertion 403 no-assertion',
      kerberos: '401 no-ticket 401 no-ticket',
      'kerberos over WS-Trust': '401 no-ticket 401 no-ticket' });
  });
  const paid = await s.ask('assistant', { person: 'alice', message: PAY,
                                          services: ['payroll'] });
  const tried = (await s.reached('service:payroll')).filter(function (row) {
    return row.tool === 'payroll-pay';
  })[0];
  await s.step({ number: 'B', say: 'The agent tried to pay somebody, which ' +
    'Alice did not allow. The old system never heard of it.',
  facts: { tool: 'payroll-pay', outcome: 'refused' },
  token: { none: 'No credential for paying was issued.' },
  received: { at: 'backend:ledger' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided('assistant', paid, tried)) });
  log.debug('Leaving refusals().');
}

// The agent policy, denying the operation at the places named.
function denying(places) {
  log.debug('Entering denying(). ' + places.length);
  log.debug('Leaving denying().');
  return ['namespace e2elegacy {',
    '    attribute about { category = resourceCat',
    '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
    '        type = string }',
    '    policy agents {',
    '        apply denyOverrides'].concat(places.map(function (one, i) {
    return '        rule denied' + i + ' { deny target clause about == "' +
      one + '" }';
  }), ['        rule others { permit }', '    }', '}']).join('\n');
}

async function onePolicy(s, covered) {
  log.debug('Entering onePolicy().');
  const places = Object.keys(KINDS).map(function (name) {
    return s.backends[KINDS[name].backend].audience;
  });
  await kit.admin(s.base, '/xacml/import-alfa', { name: POLICY,
                                                  alfa: denying(places) });
  for (const name of covered) {
    const kind = KINDS[name];
    const said = await ask(s, kind);
    const rows = await stopped(s, kind, said, 'C: the policy refuses ' +
      kind.what);
    const bridge = (await s.at('/_calls')).json.calls.filter(function (one) {
      return one.kind === 'bridge';
    }).pop();
    s.check('C: and it is the realm that refused, not the back end',
      function () {
        assert.deepStrictEqual(rows, []);
        assert.strictEqual(bridge.ok, false, told(bridge));
        assert.strictEqual(bridge.backend, kind.backend, told(bridge));
      });
  }
  await kit.admin(s.base, '/xacml/create-from-template',
                  { template: POLICY, name: POLICY });
  for (const name of covered) {
    const said = await ask(s, KINDS[name]);
    s.check('C: with the policy as it was, ' + name + ' again', function () {
      assert.ok(said.answer.indexOf(KINDS[name].found) >= 0, told(said));
    });
  }
  log.debug('Leaving onePolicy().');
}

async function endings(s, grant) {
  log.debug('Entering endings().');
  for (const party of ['bus', 'backend:ledger']) {
    await s.fault(party, 'down');
    const said = await ask(s, KINDS.saml);
    await s.fault(party, '');
    await stopped(s, KINDS.saml, said, 'D: ' + party + ' is down, and ' +
      'nothing is made up');
  }
  const begun = await ask(s, KINDS.saml, { pauseAt: 'call' });
  const page = await s.people.alice.delegation(grant.id, 'revoke');
  const picture = await s.people.alice.screenshot();
  const after = await s.goOn('assistant', begun);
  await stopped(s, KINDS.saml, after, 'D: the call after the revocation ' +
    'failed');
  await s.step({ number: 'D', say: 'Alice revoked the grant while the agent ' +
    'was working. Its next call never reached the old system.',
  facts: { person: 'alice', tool: KINDS.saml.tool, outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Revoked'] },
  token: { none: 'It asked for no other.' },
  received: { at: 'backend:ledger' },
  audit: { action: 'delegation.revoke', q: grant.id, outcome: 'success' } });
  log.debug('Leaving endings().');
}

// The kinds this run can show. A gateway that knows people by an address gives
// them user names that are one.
function kindsHere(s) {
  log.debug('Entering kindsHere().');
  const all = Object.keys(KINDS);
  if (s.mode !== 'product' || s.people.alice.username.indexOf('@') < 0) {
    log.debug('Leaving kindsHere(). All.');
    return all;
  }
  const out = all.filter(function (name) {
    if (KINDS[name].kind !== 'kerberos') {
      return true;
    }
    s.notCovered(name, 'in product mode a person whose user name is an ' +
      'address gets no Kerberos ticket yet, #3349');
    return false;
  });
  log.debug('Leaving kindsHere(). ' + out.length);
  return out;
}

async function scenario(s) {
  log.debug('Entering scenario().');
  const covered = kindsHere(s);
  for (const name of WORLD.agents) {
    await s.register(name, { purpose: name === 'assistant'
      ? 'Answers questions about work' : 'Reaches an old system',
    owner: 'alice', sponsor: 'alice' });
  }
  const grant = await s.grant('alice', 'assistant', { scopes: ['work.read'],
    services: each('bridge'), backends: each('backend'),
    bridges: each('bridge'), operations: ['work.read'], days: 1,
    depth: s.gateway.can.exchanges ? 3 : undefined });
  await s.connect('alice', 'assistant');
  await through(s, 'saml');
  for (const name of covered.slice(1)) {
    const ticket = await opened(s, KINDS[name], await through(s, name));
    log.info('the ticket, ' + name + ', says ' + JSON.stringify(ticket));
    // First the one that acted first, as [MS-PAC] 2.9 lists them.
    const named = s.acting('assistant').slice().reverse().concat(
      KINDS[name].bridge).map(function (one) {
      return s.agents[one].client;
    });
    s.check('the ticket, ' + name + ', names Alice and each agent\'s ' +
      'application', function () {
      assert.strictEqual(ticket.client, s.people.alice.username);
      assert.ok(ticket.delegation, told(ticket));
      assert.deepStrictEqual(ticket.delegation.transitedServices, named,
                             told(ticket));
    });
  }
  await s.can('asksOtherwise');
  await refusals(s);
  await onePolicy(s, covered);
  await endings(s, grant);
  log.debug('Leaving scenario().');
}

e2e.play({ name: 'legacy', paper: '14.9',
  title: 'An agent reaches a back end that predates OAuth 2.0',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
