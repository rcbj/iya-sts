// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tables_paging.js
//
// ===========================================================================
// DIRECTORY → AGENTS: THE DELEGATIONS TABLE'S SHORTENED VALUES, AND THE LISTS
// THAT PAGE (#3710).
//
// 1. A row of the delegations list shows the start of its id, its agents'
//    ids, its person, its sponsor and its operations, the whole of each in
//    the title, and the id is still the link to the delegation. The id cell
//    is the wider column. One delegation's facts draw every value whole.
// 2. The agents marked as compromised are a page of the index of the marked
//    ones, newest first, and an unmarked one leaves it.
// 3. The platforms' and the risk tab's pages ask their operation for the
//    first page when their address names none, and the address's own page
//    wins. A saved answer is the whole one.
// 4. The page of one delegation pages its open sessions and the
//    transactions waiting on it only where a caller asked one of their
//    parameters.
// 5. A pager is drawn on each list that has more than one page.
// ===========================================================================

delete process.env.CONFIG_FILE;

const agentFacts = require('../risk/agent_facts');
const DelegationsPage = require('../admin-ui/web_agent_delegations');
const RiskPage = require('../admin-ui/web_agent_risk');
const PlatformsPage = require('../admin-ui/web_agent_platforms');
const WebKit = require('../admin-ui/web_kit');
const WebPages = require('../admin-ui/web_pages');
const DelegationsApi = require('../mgmt-api/agent_delegations_api')
  .AgentDelegationsApi;

const log = require('bunyan').createLogger({ name: 'agent_tables_paging',
  level: process.env.LOG_LEVEL || 'info' });

// Invented values: a delegation, two agents, a person and an operation.
const ID = '0f1e2d3c-4b5a-4968-8778-695a4b3c2d1e';
const AGENT = 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d';
const HOST = 'b1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d';
const PERSON = 'uid=pat.example,ou=users,dc=tables,dc=example';
const OPERATION = 'urn:example:tables:ledger:read-every-entry';

function page(n, pages, param) {
  log.debug('Entering page().');
  log.debug('Leaving page().');
  return { page: n, pages: pages, perPage: 2, firstRow: 1, lastRow: 2,
           total: pages * 2, param: param, noun: '' };
}

function table(t) {
  log.debug('Entering table().');
  t.log.info('=== 1. the delegations table ===');
  const c = WebKit.context();
  const row = { id: ID, delegator: PERSON, delegatorName: '',
    delegate: 'urn:uuid:' + AGENT, delegateName: 'Ledger reader',
    sponsor: PERSON, operations: [OPERATION], state: 'active',
    expiresAt: '2099-01-01T00:00:00Z' };
  const html = DelegationsPage.render({ relationships: [row],
    filter: {}, paging: page(1, 1, 'page') }, c);
  const first = html.slice(html.indexOf('<tr class="agent-delegation"'));
  t.check(first.indexOf('<td class="ident"><a href="/admin/agent-' +
    'delegations?relationship=' + ID + '"><code title="' + ID + '">' +
    ID.slice(0, 13) + '&hellip;</code></a></td>') > 0,
  '1. the id is shortened, whole in the title, and still the link',
  first.slice(0, 300));
  t.check(html.indexOf('<th class="ident">') >= 0,
    '1. and its heading is the wider column');
  t.check(first.indexOf('<a href="/admin/agents?agent=' + AGENT +
    '"><code title="' + AGENT + '">' + AGENT.slice(0, 13) +
    '&hellip;</code></a>') > 0, '1. so is the agent\'s, a link to it');
  t.check(first.indexOf('<code title="' + PERSON + '">' +
    PERSON.slice(0, 24) + '&hellip;</code>') > 0,
  '1. the person and the sponsor are shortened, whole in the title');
  t.check(first.indexOf('<code title="' + OPERATION + '">' +
    OPERATION.slice(0, 24) + '&hellip;</code>') > 0,
  '1. and so is an operation');
  t.equal((first.split('</tr>')[0].match(/<td class="short">/g) || [])
    .length, 4, '1. the four after the id keep their values on one line');
  t.equal(html.indexOf('<code>' + ID + '</code>'), -1,
    '1. the list draws no id whole');
  const one = DelegationsPage.render({ relationship: Object.assign({},
    row, { depth: 0, delegates: [], history: [] }), state: 'active',
  chain: [row], onward: [], onwardTotal: 0 }, c);
  t.check(one.indexOf('<code>' + ID + '</code>') > 0 &&
    one.indexOf(PERSON) > 0,
  '1. one delegation\'s facts draw its values whole');
  log.debug('Leaving table().');
}

function make() {
  log.debug('Entering make().');
  const entries = {};
  const made = new agentFacts.constructor(Object.assign({
    setting: () => undefined,
    now: Date.now,
    agents: () => ({ one: () => ({}),
      noteCompromised: function (id, marked) {
        entries[id] = marked;
        return true;
      },
      lifecycleOf: () => 'active' }),
    metrics: () => ({ record: function () {
      log.debug('Entering record(). Nothing is counted.');
    } }),
    response: () => ({ assessed: function () {
      log.debug('Entering assessed(). Nothing is told.');
    }, marked: function () {
      log.debug('Entering marked(). Nothing is told.');
    } })
  }, agentFacts.constructor.localStores()));
  log.debug('Leaving make().');
  return made;
}

function marked(t) {
  log.debug('Entering marked().');
  t.log.info('=== 2. the marked agents, a page at a time ===');
  const facts = make();
  const ids = [1, 2, 3, 4, 5].map((n) => n + AGENT.slice(1));
  ids.forEach(function (id) {
    t.equal(facts.compromise({ subject: id, reason: 'r' + id[0] }).ok, true,
      '2. ' + id[0] + ' is marked');
  });
  t.equal(facts.markedCount(), 5, '2. five are counted off the index');
  const firstPage = facts.markedPage(0, 2);
  t.equal(firstPage.total, 5, '2. a page knows the total');
  t.equal(firstPage.rows.map((one) => one.agentId[0]).join(), '5,4',
    '2. the first page is the newest');
  t.equal(facts.markedPage(4, 2).rows.map((one) => one.agentId[0]).join(),
    '1', '2. the last page is the oldest');
  t.equal(facts.clearCompromise({ subject: ids[4] }).ok, true,
    '2. one is cleared');
  t.equal(facts.markedPage(0, 9).rows.map((one) => one.agentId[0]).join(),
    '4,3,2,1', '2. and it leaves the index');
  t.equal(facts.marked().length, 4, '2. the newest marked are the same rows');
  log.debug('Leaving marked().');
}

function defaults(t) {
  log.debug('Entering defaults().');
  t.log.info('=== 3. the first page is asked when none is ===');
  t.equal(WebPages.operationQuery('/admin/agent-platforms', {},
    ['platform', 'q', 'page', 'per']).page, '1',
  '3. the platforms ask the first page');
  t.equal(WebPages.operationQuery('/admin/agent-platforms', { page: '3' },
    ['platform', 'q', 'page', 'per']).page, '3',
  '3. and the address\'s own page wins');
  t.equal(WebPages.operationQuery('/admin/agent-risk', {},
    ['agent', 'page', 'per']).page, '1', '3. so does the risk tab');
  t.equal(WebPages.operationQuery('/admin/agent-risk', {}, ['agent']).page,
    undefined, '3. a name the operation does not declare is not asked');
  const asked = WebPages.operationQuery('/admin/agent-delegations', {},
    ['relationship', 'sessionsPage', 'waitingPage']);
  t.check(asked.sessionsPage === '1' && asked.waitingPage === '1',
    '3. one delegation asks for its sessions and its waiting in pages',
    JSON.stringify(asked));
  log.debug('Leaving defaults().');
}

function parts(t) {
  log.debug('Entering parts().');
  t.log.info('=== 4. one delegation\'s parts page when asked ===');
  t.equal(DelegationsApi.pagesParts({}), false,
    '4. a caller who asks nothing is answered every one');
  t.equal(DelegationsApi.pagesParts({ sessionsPage: '2' }), true,
    '4. a sessions page pages them');
  t.equal(DelegationsApi.pagesParts({ per: '10' }), true,
    '4. and so does per');
  t.equal(DelegationsApi.pagesParts({ onwardPage: '2' }), false,
    '4. what was passed on pages on its own');
  log.debug('Leaving parts().');
}

function pagers(t) {
  log.debug('Entering pagers().');
  t.log.info('=== 5. a pager on each list of more than one page ===');
  const c = WebKit.context();
  const risk = RiskPage.render({ compromised: [{ agentId: AGENT,
    at: '2026-12-30T00:00:00Z', source: 'administrator', by: 'pat',
    reason: '' }], paging: page(1, 3, 'page') }, c);
  t.check(risk.indexOf('id="list-page"') > 0 &&
    risk.indexOf('/admin/agent-risk?per=2&amp;page=2') > 0,
  '5. the marked agents have one', risk.slice(0, 200));
  const platforms = PlatformsPage.render({ platforms: [],
    paging: page(2, 2, 'page') }, Object.assign({}, c, { query: {} }));
  t.check(platforms.indexOf('id="list-page"') > 0,
    '5. so do the platforms');
  const row = { id: ID, delegator: PERSON, delegate: 'urn:uuid:' + AGENT,
    sponsor: PERSON, operations: [], state: 'active', expiresAt: '' };
  const one = DelegationsPage.render({ relationship: Object.assign({}, row,
    { depth: 0, delegates: [], history: [] }), state: 'active',
  chain: [row], onward: [row], onwardTotal: 6,
  onwardPaging: page(1, 3, 'onwardPage'),
  sessions: [], sessionsPaging: page(1, 2, 'sessionsPage'),
  waiting: [], waitingPaging: page(1, 1, 'waitingPage') },
  Object.assign({}, c, { query: { relationship: ID, sessionsPage: '1' } }));
  t.check(one.indexOf('id="list-onwardPage"') > 0 &&
    one.indexOf('id="list-sessionsPage"') > 0 &&
    one.indexOf('id="list-waitingPage"') < 0,
  '5. one delegation pages what was passed on and its sessions');
  t.check(one.indexOf('?relationship=' + ID + '&amp;sessionsPage=1&amp;' +
    'onwardPage=2') > 0, '5. a link keeps the delegation and the others');
  t.equal(one.indexOf(c.t.html('consoleAgentDelegations.moreOnward',
    { shown: 1, total: 6 })), -1,
  '5. and the pager takes the place of the note');
  log.debug('Leaving pagers().');
}

function run(t) {
  log.debug('Entering run().');
  table(t);
  marked(t);
  defaults(t);
  parts(t);
  pagers(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_tables_paging',
  describe: 'Directory → Agents (#3710): the delegations table\'s ' +
    'shortened values with the whole of each in the title, and the lists ' +
    'that page',
  run: run
};
