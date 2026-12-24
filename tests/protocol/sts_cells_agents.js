// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_cells_agents.js
//
// ===========================================================================
// AN AGENT WHOSE PERSON IS HOMED IN ANOTHER CELL (#3259), OVER HTTP.
//
// Everything about the agent is asked at cell A. Its owner is homed at cell
// B, and only cell B holds their entry, so cell A asks cell B whether they
// stand (`common/cell_people.ts`).
//
// 1. THE TRANSFER RULES ARE ASKED FIRST. Under the strict default cell B may
//    not say, and registering the agent is refused as unavailable, not as
//    "no such person". The code on the audit row is the rule's.
// 2. The realm permits the transfer. The agent, its host and a delegation
//    are made at cell A and name the owner.
// 3. The agent works at cell A: a token of its own, and one for the owner
//    after they approved the payment. The request waits at cell A and the
//    owner's portal is at home, so cell B asks cell A for it and sends the
//    answer there (`common/cell_approvals.ts`). While the realm permits only
//    the transfer to cell A, the list says how many wait there, and the owner
//    opens that cell's own page. With both permitted it is one list. The
//    same transaction asked for at cell B while it waits is refused there:
//    it is one in the realm (#3282).
// 4. A hold on the owner's agents at that host stops both, and lifted, both
//    work.
// 5. Somebody else who is homed at cell B is disabled there: at the next
//    request cell A refuses them as a sponsor. Enabled again, it does not.
// 6. The owner withdraws the delegation at home, and cell A issues nothing
//    for them. The agent is then ended at cell A.
//
// `local: true`: this repository's own `/admin-api` and stack. It declines to
// run in every mode but `cells`. The realm is left standing; its agent is
// terminated.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const cellsKit = require('./cells_kit.js');
const expectation = require('./expectation.js');
const kit = require('./agent_job_kit.js');
const portalSignin = require('./portal_signin.js');
const worlds = require('./agent_exchange_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_cells_agents',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = kit.stamp();
const REALM = ('cag' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const OWNER = 'cag-owner-' + STAMP;
const OTHER = 'cag-other-' + STAMP;
const WITHHELD = 'STS-CELL-0220';
const HELD = 'STS-AGENT-0223';
// How long a write of one cell's may take to be read by the other: the poll
// of the global tier's change log. The other cells jobs wait as long.
const WITHIN_MS = 60000;

const job = kit.counter(log);

// Asks the other cell until it has read what was written here.
function reaches(what, probe) {
  log.debug('Entering reaches(). ' + what);
  log.debug('Leaving reaches().');
  return cellsKit.until(what, WITHIN_MS, probe);
}

async function get(base, path) {
  log.debug('Entering get(). ' + path);
  const r = await cellsKit.api(base, 'GET', path);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' +
                     r.raw.slice(0, 300));
  log.debug('Leaving get().');
  return r.body;
}

function payment(audience, id) {
  log.debug('Entering payment().');
  log.debug('Leaving payment().');
  return { type: 'agent_transaction', transaction_id: id, actions: ['pay'],
           identifier: audience + 'accounts/1', payee: 'Acme Ltd',
           amount: '125.00', currency: 'EUR' };
}

// The owner's own token, from a sign-in that is redirected to the public
// name, which is cell A's, and the browser that has the session.
async function ownersToken(realm, w) {
  log.debug('Entering ownersToken().');
  const site = 'https://' + w.web + '.example.com/';
  const jar = new cellsKit.Jar();
  const pair = cellsKit.pkce();
  const start = realm.b + '/oauth2/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: w.web, redirect_uri: site + 'callback',
    scope: 'openid', resource: site, state: 'cag-' + STAMP,
    code_challenge: pair.challenge, code_challenge_method: 'S256' });
  const screen = await cellsKit.signInScreen(jar, start, OWNER, w.password);
  const flow = await cellsKit.drive(jar, screen.posted.location,
                                    site + 'callback');
  assert.ok(flow.code, 'no code: ' + JSON.stringify(flow.hops.slice(-2)) +
    ' ' + (flow.stopped ? cellsKit.said(flow.stopped.text) : flow.error));
  const r = await cellsKit.tokenCall(realm.b, {
    grant_type: 'authorization_code', code: flow.code,
    redirect_uri: site + 'callback', code_verifier: pair.verifier,
    client_id: w.web, client_secret: w.secretOf(w.web) });
  assert.ok(r.status === HttpStatus.OK && r.body.access_token,
            r.raw.slice(0, 300));
  log.debug('Leaving ownersToken().');
  return { token: r.body.access_token, cookie: jar.header() };
}

async function refusedByRule(realm, w, client) {
  log.debug('Entering refusedByRule().');
  const asked = function () {
    return kit.call('POST', realm.a + '/admin-api/agents/create',
      { owner: OWNER, sponsor: OWNER, purpose: 'a cell\'s ' + client });
  };
  const r = await kit.refusedAs(realm.a, WITHHELD, asked, function (one) {
    return one.status === HttpStatus.SERVICE_UNAVAILABLE &&
      one.json.ok === false;
  });
  job.check('1. their home may not say: unavailable, and nobody is called ' +
    'unknown', function () {
    assert.ok(!/no such|not exist|nobody|name a person/i.test(r.text),
              r.text.slice(0, 300));
  });
  log.debug('Leaving refusedByRule().');
}

// Permits transfers in the realm, and waits until both cells have read it.
async function permit(realm, transfers) {
  log.debug('Entering permit(). ' + transfers.join());
  await cellsKit.setSetting(realm.a, 'cells.permittedTransfers',
                            transfers.join(','));
  for (const base of [realm.a, realm.b]) {
    await reaches('both cells read the permitted transfers',
      async function () {
        const value = JSON.stringify(await cellsKit.settingAt(base,
          'cells.permittedTransfers') || '');
        return transfers.every((one) => value.indexOf(one) >= 0);
      });
  }
  log.debug('Leaving permit().');
}

async function registered(realm, w, client, ownerDn) {
  log.debug('Entering registered().');
  const agent = await kit.agent(realm.a, OWNER, client, 'cells ' + STAMP);
  agent.host = (await kit.host(realm.a, ownerDn, client)).id;
  agent.delegation = (await kit.delegate(realm.a, ownerDn, agent.urn, ownerDn,
    { scopes: [w.scope], heldScopes: [w.scope], audiences: [w.audience],
      operations: ['pay'], approval: 'ciba' })).id;
  const seen = (await get(realm.a, '/agents?agent=' + agent.id)).agent;
  job.check('2. cell A registers the agent, its host and a delegation, and ' +
    'they name the owner', function () {
    assert.strictEqual(seen.owner.toLowerCase(), ownerDn.toLowerCase());
    assert.strictEqual(seen.sponsor.toLowerCase(), ownerDn.toLowerCase());
  });
  await reaches('cell B knows the agent, its host and the delegation',
    async function () {
      const at = await cellsKit.api(realm.b, 'GET', '/agents?agent=' +
                                    agent.id);
      const host = await cellsKit.api(realm.b, 'GET', '/agent-hosts?host=' +
                                      agent.host);
      const row = await cellsKit.api(realm.b, 'GET',
        '/agent-delegations?relationship=' + agent.delegation);
      return at.raw.indexOf(client) >= 0 &&
        host.raw.indexOf(agent.host) >= 0 &&
        row.raw.indexOf(agent.delegation) >= 0;
    });
  log.debug('Leaving registered().');
  return agent;
}

// Whether cell A issues the agent a token of its own.
async function itself(w, agent) {
  log.debug('Entering itself().');
  const r = await w.token(agent.client, { grant_type: 'client_credentials' });
  log.debug('Leaving itself(). ' + r.status);
  return r;
}

async function uses(realm, w, agent, transfers) {
  log.debug('Entering uses().');
  const own = await itself(w, agent);
  job.check('3. cell A issues the agent a token of its own', function () {
    assert.ok(worlds.issued(own), own.text.slice(0, 400));
  });
  let made = 0;
  let portal = null;
  const LIST = '/account-api/agent-approvals';
  const list = async function (query) {
    const r = await portal.api('GET', LIST + (query || ''));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    return r.json;
  };
  // One payment, approved in the browser the owner signed in with, and
  // what the exchange at cell A answers. `find` reads the owner's list.
  const pay = async function (find) {
    made += 1;
    const id = 'cells-' + made;
    const signed = await ownersToken(realm, w);
    const go = function (at) {
      return w.exchange(agent.client, signed.token, { authorization_details:
        JSON.stringify([payment(w.audience, id)]) }, at);
    };
    const first = await go();
    if (first.json.error !== 'authorization_pending') {
      return first;
    }
    if (made === 1) {
      // Another session of the agent's there is other contents.
      const other = await go(realm.b + '/oauth2/token');
      job.check('3. the same transaction cannot be asked for at cell B',
        function () {
          assert.ok(other.json.error === 'invalid_request' &&
            /another region|does not match/.test(other.text),
          other.status + ' ' + other.text.slice(0, 400));
        });
    }
    portal = portal || await portalSignin.signInToThePortal(realm.a, OWNER,
      null, { cookie: signed.cookie });
    const rows = await find(list);
    const row = rows.filter((one) => one.transactionId === id)[0];
    assert.ok(row && row.region, 'nothing waits: ' +
              JSON.stringify(rows).slice(0, 300));
    const said = await portal.api('POST', LIST,
      { action: 'approve', id: row.id, region: row.region });
    assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
    return go();
  };
  const paid = await pay(async function (read) {
    const home = await read();
    const there = (home.elsewhere || [])[0] || {};
    job.check('3. the owner\'s list at home says that something waits at ' +
      'cell A, and not what', function () {
      assert.ok(home.rows.length === 0 && there.reason === 'withheld' &&
        there.waiting === 1 && there.view === true &&
        JSON.stringify(home).indexOf('Acme') < 0, JSON.stringify(home));
    });
    return (await read('?region=' + encodeURIComponent(there.region))).rows;
  });
  job.check('3. they open that page, approve, and the token is issued',
    function () {
      assert.ok(worlds.issued(paid), paid.text.slice(0, 400));
    });
  await permit(realm, [transfers.toA, transfers.toB]);
  const again = await pay(async function (read) {
    const home = await read();
    job.check('3. with both transfers permitted it is one list', function () {
      assert.ok(home.rows.length >= 1 && !home.elsewhere,
                JSON.stringify(home).slice(0, 400));
    });
    return home.rows;
  });
  job.check('3. and an approval from it is good too', function () {
    assert.ok(worlds.issued(again), again.text.slice(0, 400));
  });
  const live = await w.introspect(paid.json.access_token);
  job.check('3. which is good at cell A', function () {
    assert.strictEqual(live.active, true, JSON.stringify(live));
  });
  log.debug('Leaving uses().');
  return pay;
}

async function held(realm, w, agent, ownerDn) {
  log.debug('Entering held().');
  const id = await kit.hold(realm.a, ownerDn, agent.host);
  await kit.refusedAs(realm.a, HELD, function () {
    return itself(w, agent);
  }, (r) => !worlds.issued(r));
  job.check('4. a hold on the owner stops the agent at cell A',
    function () {});
  await reaches('cell B has the hold', async function () {
    const r = await cellsKit.api(realm.b, 'GET', '/agent-holds');
    return r.raw.indexOf(id) >= 0;
  });
  await kit.admin(realm.a, '/agent-holds/restore', { holdId: id });
  const back = await itself(w, agent);
  job.check('4. and lifted, it works', function () {
    assert.ok(worlds.issued(back), back.text.slice(0, 400));
  });
  log.debug('Leaving held().');
}

async function disabled(realm, client) {
  log.debug('Entering disabled().');
  const set = async function (act) {
    const r = await cellsKit.api(realm.b, 'POST', '/users/' + act,
                                 { user: OTHER });
    assert.strictEqual(r.status, HttpStatus.OK, r.raw.slice(0, 300));
  };
  const sponsored = function () {
    return kit.call('POST', realm.a + '/admin-api/agents/create',
      { owner: OWNER, sponsor: OTHER, purpose: 'another of ' + client });
  };
  await set('disable');
  const refused = await sponsored();
  job.check('5. disabled at home, they are no sponsor at cell A at the ' +
    'next request: a no, and not unavailable', function () {
    assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST,
                       refused.text.slice(0, 300));
  });
  await set('enable');
  const again = await sponsored();
  job.check('5. and enabled, they are', function () {
    assert.ok(again.status === HttpStatus.OK && again.json.ok !== false,
              again.text.slice(0, 400));
  });
  await kit.admin(realm.a, '/agents/terminate',
                  { id: again.json.agent.id, reason: 'the job is over' });
  log.debug('Leaving disabled().');
}

async function withdrawn(realm, w, agent, pay, portal) {
  log.debug('Entering withdrawn().');
  const said = await portal.act('/portal/agent-delegations/delegation',
    { action: 'revoke', id: agent.delegation });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  await reaches('cell A knows that the delegation is withdrawn',
    async function () {
      const row = (await get(realm.a, '/agent-delegations?relationship=' +
                             agent.delegation)).relationship;
      return row && row.status === 'revoked';
    });
  const refused = await pay(() => []);
  job.check('6. withdrawn at home, nothing is issued for the owner at ' +
    'cell A', function () {
    assert.ok(!worlds.issued(refused) &&
      refused.json.error !== 'authorization_pending',
    refused.text.slice(0, 300));
  });
  await kit.admin(realm.a, '/agents/terminate',
                  { id: agent.id, reason: 'the job is over' });
  const over = await itself(w, agent);
  job.check('6. and the agent is ended at cell A', function () {
    assert.ok(!worlds.issued(over), over.text.slice(0, 300));
  });
  log.debug('Leaving withdrawn().');
}

async function test() {
  log.debug('Entering test().');
  const cells = cellsKit.cellsFromEnv();
  if (!cells) {
    expectation.declineToRun(log, 'STS_TEST_CELL_B_URL is not set: this is ' +
      'not the `cells` mode (./run-tests.sh --modes=cells), so there is no ' +
      'second cell for the owner to be homed in.');
    log.debug('Leaving test(). Skipped.');
    return;
  }
  const realm = await cellsKit.throwawayRealm(cells, REALM);
  const w = await worlds.world(realm.a);
  const client = await w.client('elsewhere');
  for (const name of [OWNER, OTHER]) {
    const made = await cellsKit.createPerson(realm.a, name, w.password,
                                             cells.ids.b);
    assert.strictEqual(made.status, HttpStatus.OK, made.raw.slice(0, 300));
  }
  await cellsKit.homed(realm.a, REALM, cells.ids.b, 2);
  // The entry's DN, where the entry is.
  const want = 'uid=' + OWNER.toLowerCase() + ',';
  const row = ((await get(realm.b, '/ldap/directory?per=50&q=' +
    encodeURIComponent(OWNER))).entries || []).filter((one) =>
    String(one.dn || '').toLowerCase().indexOf(want) === 0)[0];
  assert.ok(row, 'cell B holds no entry for ' + OWNER);

  log.info('=== 1. the transfer rules ===');
  await refusedByRule(realm, w, client);
  const transfers = {
    toA: cells.jurisdictions.b + '>' + cells.jurisdictions.a,
    toB: cells.jurisdictions.a + '>' + cells.jurisdictions.b };
  await permit(realm, [transfers.toA]);
  await reaches('cell B knows the client',
    async function () {
      const known = await get(realm.b, '/applications?application=' +
                              encodeURIComponent(client));
      return known.found;
    });

  log.info('=== 2. registered and delegated at cell A ===');
  const agent = await registered(realm, w, client, row.dn);
  log.info('=== 3. used, with an approval ===');
  const pay = await uses(realm, w, agent, transfers);
  log.info('=== 4. held ===');
  await held(realm, w, agent, row.dn);
  log.info('=== 5. disabled at home ===');
  await disabled(realm, client);
  log.info('=== 6. withdrawn at home, and ended ===');
  const portal = await portalSignin.signInToThePortal(realm.b, OWNER, null,
    { password: w.password, publicBase: realm.a });
  await withdrawn(realm, w, agent, pay, portal);

  assert.strictEqual(job.checks, 15, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' check(s) passed.');
  log.info('Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
