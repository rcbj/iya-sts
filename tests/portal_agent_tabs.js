// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_agent_tabs.js
//
// ===========================================================================
// THE PORTAL'S AGENTS PAGE AND ITS TABS (#3272), in process.
//
//   A  the bar: the tabs in order, the open one marked, a page under a tab
//      drawn with it, and no bar on a page of another part of the portal
//   B  the tabs a person has: a page an administrator turned off, a tab with
//      nothing in it, and the open tab, which is drawn in any case
//   C  what waits: the number, its words for a screen reader, and the list
//      that is drawn putting its own number in the place of an older one
//   D  the column has one entry, marked as open on every tab
//   E  the runtime: /portal/agents becomes the first tab the person has, and
//      an old address with its query is asked as it is
//   F  what was typed in one tab is back after a look at another, in the form
//      it was typed in only, and never a password; it is forgotten on leaving
//      the page and with a change of account
//   G  every language names each tab
// ===========================================================================

const fs = require('fs');
const path = require('path');
const PortalPages = require('../portal/web_portal_pages');
const PortalRuntime = require('../portal/web_portal_runtime');
const PortalShell = require('../portal/web_portal_shell');
const AgentTabs = require('../portal/web_agent_tabs');
const Typed = require('../portal/web_typed');
const messages = require('../common/web_messages');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'portal_agent_tabs',
  level: process.env.LOG_LEVEL || 'info' });

const LOCALES = path.join(__dirname, '..', 'common', 'locales');
const LANGUAGES = ['ar', 'de', 'en', 'es', 'fil', 'fr', 'hi', 'sv',
                   'zh-Hans', 'zh-Hant'];
const APPROVALS = '/portal/agent-approvals';
const HOSTS = '/portal/agent-hosts';
const SPONSORS = '/portal/agent-sponsorships';
const DELEGATIONS = '/portal/agent-delegations';

function translator(language) {
  log.debug('Entering translator(). ' + language);
  const flat = {};
  ['portal', 'portalAgents', 'browser'].forEach(function (name) {
    const words = JSON.parse(fs.readFileSync(
      path.join(LOCALES, name, language + '.json'), 'utf8'));
    Object.keys(words).forEach(function (key) {
      flat[name + '.' + key] = words[key];
    });
  });
  log.debug('Leaving translator().');
  return messages.WebTranslator.fromData({ locale: language,
    catalogs: { [language]: flat, en: flat } });
}

const T = translator('en');

function tasks(waiting) {
  log.debug('Entering tasks().');
  log.debug('Leaving tasks().');
  return { kind: 'tasks', rows: [], waiting: waiting,
           paging: { page: 1, pages: 1, per: 20, total: waiting } };
}

// The bar's links, in order: `[address, words, aria-current, aria-label]`.
function bar(html) {
  log.debug('Entering bar().');
  const nav = (/<nav class="ptabbar agenttabs"[^>]*>(.*?)<\/nav>/s
    .exec(html) || [])[1] || '';
  const out = (nav.match(/<a .*?<\/a>/gs) || []).map(function (one) {
    const of = function (name) {
      return (new RegExp(name + '="([^"]*)"').exec(one) || [])[1] || '';
    };
    return [of('href'), one.replace(/<[^>]*>/g, ''), of('aria-current'),
            of('aria-label')];
  });
  log.debug('Leaving bar(). ' + out.length);
  return out;
}

function draw(at, view, offers) {
  log.debug('Entering draw(). ' + at);
  log.debug('Leaving draw().');
  return PortalPages.render(at, view, { t: T, query: {},
    me: offers ? { offers: offers } : undefined });
}

function checkBar(t) {
  log.debug('Entering checkBar().');
  const all = bar(draw(APPROVALS, tasks(0)));
  t.check(all.map((one) => one[1]).join() ===
    'Approvals,Notifications,Delegations,Hosts,Sponsorships,Supervision' &&
    all.filter((one) => one[2]).length === 1 && all[0][2] === 'page',
  'A. the tabs, in their order, with the open one marked',
  JSON.stringify(all));
  const under = bar(draw(HOSTS + '/host', { host: null }));
  t.check(under.length === 6 && under[3][2] === 'true' &&
    under[3][0] === HOSTS,
  'A. a page under a tab has the bar, and its tab leads to the list',
  JSON.stringify(under));
  t.check(PortalPages.PAGES.every(function (row) {
    return !!AgentTabs.of(row.path) ===
      /agent-(approvals|notif|deleg|hosts|spon|super)/.test(row.path);
  }) && !AgentTabs.of('/portal/agent-approvalsx') &&
    !AgentTabs.of('/portal/agent-evidence') && !AgentTabs.of('/portal'),
  'A. no other page of the portal is in the bar');
  log.debug('Leaving checkBar().');
}

function checkShown(t) {
  log.debug('Entering checkShown().');
  const offers = { pages: { agentDelegations: false,
                            agentSupervision: false },
                   tabs: { agentHosts: false, agentSponsorships: true } };
  const some = bar(draw(APPROVALS, tasks(0), offers)).map((one) => one[1]);
  t.check(some.join() === 'Approvals,Notifications,Sponsorships',
    'B. a page that is off and a tab with nothing in it are not drawn',
    some.join());
  const open = bar(draw(HOSTS, { kind: 'hosts', rows: [] }, offers));
  t.check(open.length === 4 && open.some((one) => one[0] === HOSTS &&
    one[2] === 'page'), 'B. the open tab is drawn in any case',
  JSON.stringify(open));
  t.check(AgentTabs.first({ pages: { agentApprovals: false } }) ===
    '/portal/agent-notifications' && AgentTabs.first(null) === APPROVALS &&
    AgentTabs.first({ pages: { agentApprovals: false,
      agentNotifications: false, agentDelegations: false,
      agentSupervision: false },
    tabs: { agentHosts: false, agentSponsorships: false } }) === '',
  'B. the first tab a person has, or none');
  log.debug('Leaving checkShown().');
}

function checkWaiting(t) {
  log.debug('Entering checkWaiting().');
  const offers = { waiting: { agentApprovals: 4, agentSponsorships: 2 } };
  const first = bar(draw(HOSTS, { kind: 'hosts', rows: [] }, offers));
  t.check(first[0][1] === 'Approvals 4' &&
    first[0][3] === 'Approvals, 4 waiting' &&
    first[4][1] === 'Sponsorships 2' && first[1][1] === 'Notifications' &&
    first[1][3] === '', 'C. a tab with something waiting says how many',
  JSON.stringify(first));
  const now = bar(draw(APPROVALS, tasks(3), offers));
  const next = bar(draw(HOSTS, { kind: 'hosts', rows: [] }, offers));
  t.check(now[0][1] === 'Approvals 3' && next[0][1] === 'Approvals 3' &&
    next[4][1] === 'Sponsorships 2',
  'C. a list that is drawn has the number of now, on the next tab as well',
  JSON.stringify([now, next]));
  const over = bar(draw('/portal/agent-supervision', { kind: 'supervision',
    show: 'held', find: '', rows: [],
    waiting: [{ show: 'quarantined', count: 1 }, { show: 'held', count: 2 },
              { show: 'overdue', count: 0 }, { show: 'suspended', count: 7 }],
    paging: { page: 1, pages: 1, per: 20, total: 0 } }, offers));
  t.check(over[5][1] === 'Supervision 3' && over[5][2] === 'page',
    'C. a supervisor sees what waits, and not what is only suspended (#3271)',
    JSON.stringify(over));
  const none = bar(draw(APPROVALS, tasks(0), offers));
  t.check(none[0][1] === 'Approvals' && none[0][3] === '',
    'C. and none when nothing waits any more', JSON.stringify(none));
  log.debug('Leaving checkWaiting().');
}

function checkColumn(t) {
  log.debug('Entering checkColumn().');
  const nav = PortalShell.navBar(DELEGATIONS, T, 'owned');
  t.check((nav.match(/agent/g) || []).length === 0 &&
    /aria-current="page">Agents</.test(nav) &&
    PortalShell.sectionKeyOf(DELEGATIONS) === 'owned' &&
    PortalShell.headingFor(DELEGATIONS, T) === 'Agents',
  'D. the column has Agents under Resources I own, open on a tab');
  const under = PortalShell.navBar(DELEGATIONS + '/delegation', T, 'owned');
  t.check(/<a href="\/portal\/agents">Agents</.test(under),
    'D. and leads back from a page under a tab');
  t.check(PortalShell.navBar('/portal', T, 'owned',
    { pages: { agents: false } }).indexOf('/portal/agents') < 0,
  'D. it leaves the column when the page is off');
  log.debug('Leaving checkColumn().');
}

// A form of one text box, one list, one box and one password, drawn anew by
// each call, as a page is.
function form(id) {
  log.debug('Entering form(). ' + id);
  const el = function (name, type, more) {
    return Object.assign({ name: name, type: type, value: '',
      defaultValue: '', getAttribute: () => null }, more);
  };
  const option = function (value, drawn) {
    return { value: value, selected: drawn, defaultSelected: drawn };
  };
  const out = { elements: [el('id', 'hidden', { value: id }),
    el('agent', 'text'), el('note', 'textarea'),
    el('days', 'select-one', { options: [option('30', true),
                                         option('90', false)] }),
    el('chain', 'checkbox', { value: '1', checked: false,
                              defaultChecked: false }),
    el('password', 'password')],
  getAttribute: (name) => name === 'action' ? '/portal/x' : null };
  log.debug('Leaving form().');
  return out;
}

function doc(forms) {
  log.debug('Entering doc().');
  log.debug('Leaving doc().');
  return { querySelectorAll: () => forms };
}

function type(one) {
  log.debug('Entering type().');
  one.elements[1].value = 'urn:uuid:1';
  one.elements[2].value = 'why <b>';
  one.elements[3].options[0].selected = false;
  one.elements[3].options[1].selected = true;
  one.elements[4].checked = true;
  one.elements[5].value = 'hunter2';
  log.debug('Leaving type().');
}

function held(one) {
  log.debug('Entering held().');
  log.debug('Leaving held().');
  return [one.elements[1].value, one.elements[2].value,
          one.elements[3].options[1].selected, one.elements[4].checked,
          one.elements[5].value];
}

function checkTyped(t) {
  log.debug('Entering checkTyped().');
  const one = form('one');
  type(one);
  const kept = Typed.keep(doc([form('two'), one]));
  const again = [form('three'), form('one')];
  const some = Typed.put(doc(again), kept);
  t.check(some === true && JSON.stringify(held(again[1])) ===
    '["urn:uuid:1","why <b>",true,true,""]' &&
    JSON.stringify(held(again[0])) === '["","",false,false,""]',
  'F. what was typed is back in its own form, and never a password',
  JSON.stringify(again.map(held)));
  t.check(JSON.stringify(kept).indexOf('hunter2') < 0,
    'F. a password is not kept at all');
  const twins = [form('one'), form('one')];
  t.check(Typed.put(doc(twins), kept) === false &&
    twins.every((x) => held(x)[0] === '') &&
    Typed.put(doc([form('one')]), undefined) === false,
  'F. two forms alike get nothing, and nor does a page nothing was kept for');
  log.debug('Leaving checkTyped().');
}

// The real runtime over an address, with what it asks and draws recorded.
function portal(offers) {
  log.debug('Entering portal().');
  const location = { origin: 'https://sts.example.com', pathname: '/portal',
                     search: '', hash: '' };
  const go = function (to) {
    const url = new URL(to, location.origin);
    location.pathname = url.pathname;
    location.search = url.search;
    location.hash = url.hash;
  };
  const env = { location: location, navigator: {}, window: null,
    sessionStorage: { getItem: () => null, setItem: () => undefined,
                      removeItem: () => undefined },
    history: { replaceState: (_a, _b, to) => go(to),
               pushState: (_a, _b, to) => go(to) },
    document: { forms: [], querySelectorAll: function () {
      return this.forms;
    } } };
  const rt = new PortalRuntime(env);
  const seen = { asked: [], drawn: [] };
  Object.assign(rt, { seen: seen, t: T, me: { user: {}, offers: offers },
    accessToken: 'token',
    operationQuery: async (_operation, query) => query,
    apiJson: async function (_method, at) {
      seen.asked.push(at);
      return { status: HttpStatus.OK, json: tasks(0) };
    },
    put: function (_title, html) {
      seen.drawn.push(html);
      this.dirty = false;
      this.drawnAt = location.pathname + location.search;
      // The page of its own forms, as they are when drawn.
      env.document.forms = [form(location.pathname)];
    } });
  rt.at = function () {
    return location.pathname + location.search;
  };
  rt.form = function () {
    return env.document.forms[0];
  };
  log.debug('Leaving portal().');
  return rt;
}

async function checkRuntime(t) {
  log.debug('Entering checkRuntime().');
  const home = portal({ pages: { agentApprovals: false } });
  await home.go('/portal/agents');
  t.check(home.at() === '/portal/agent-notifications' &&
    home.seen.asked.join() === '/account-api/agent-notifications',
  'E. /portal/agents becomes the first tab the person has',
  JSON.stringify([home.at(), home.seen.asked]));
  const off = portal({ pages: { agents: false } });
  await off.go('/portal/agents');
  t.check(off.seen.asked.length === 0 && off.seen.drawn.length === 1 &&
    off.seen.drawn[0].indexOf('turned off') > 0,
  'E. and says that it is turned off where it is',
  off.seen.asked.join());
  const link = portal({ tabs: { agentHosts: false } });
  await link.go(HOSTS + '/host?id=7');
  t.check(link.at() === HOSTS + '/host?id=7' &&
    link.seen.asked.join() === '/account-api/agent-hosts/host?id=7',
  'E. an address in a mail opens its tab with its query',
  JSON.stringify([link.at(), link.seen.asked]));

  const rt = portal({});
  await rt.go(DELEGATIONS);
  type(rt.form());
  rt.dirty = true;
  await rt.go(APPROVALS);
  const other = held(rt.form());
  await rt.go(DELEGATIONS);
  t.check(other[0] === '' && held(rt.form())[0] === 'urn:uuid:1' &&
    rt.dirty === true,
  'F. it is there after a look at another tab, and still counts as typed',
  JSON.stringify([other, held(rt.form()), rt.dirty]));
  await rt.go(SPONSORS);
  await rt.go('/portal/ciba');
  await rt.go(DELEGATIONS);
  t.check(held(rt.form())[0] === '' && rt.dirty === false,
    'F. it is forgotten when the reader leaves the page');
  type(rt.form());
  rt.dirty = true;
  await rt.go(APPROVALS);
  rt.discardViews();
  t.check(JSON.stringify(rt.typed) === '{}',
    'F. and with a change of account');
  await checkAnswered(t);
  log.debug('Leaving checkRuntime().');
}

// The page after its form was answered, at the address that names an agent.
async function checkAnswered(t) {
  log.debug('Entering checkAnswered().');
  const at = DELEGATIONS + '?agent=7';
  const rt = portal({});
  await rt.go(at);
  type(rt.form());
  rt.dirty = true;
  await rt.answered(DELEGATIONS, { status: HttpStatus.BAD_REQUEST,
    json: { ok: false, errors: ['No.'] } });
  t.check(rt.at() === at && held(rt.form())[0] === 'urn:uuid:1' &&
    held(rt.form())[4] === '' && rt.dirty === true,
  'H. a refused form is still there with what was typed, less a password',
  JSON.stringify([rt.at(), held(rt.form())]));
  await rt.answered(DELEGATIONS, { status: HttpStatus.OK,
    json: { ok: true, message: 'Delegated.', go: DELEGATIONS } });
  t.check(rt.at() === DELEGATIONS &&
    rt.seen.asked.pop() === '/account-api/agent-delegations',
  'H. one that was accepted leads to the list, away from the agent',
  rt.at());
  await rt.go(at);
  t.check(held(rt.form())[0] === '' && rt.dirty === false,
    'H. and what was sent is not typed in again', JSON.stringify(
      held(rt.form())));
  log.debug('Leaving checkAnswered().');
}

function checkLanguages(t) {
  log.debug('Entering checkLanguages().');
  LANGUAGES.forEach(function (language) {
    const words = translator(language);
    const names = AgentTabs.TABS.map(function (one) {
      return words.text('portalAgents.tabs', { name: one.key });
    });
    const said = words.text('portalAgents.tabWaiting',
      { tab: names[0], n: '3' });
    t.check(new Set(names).size === names.length &&
      names.every((name, n) => !!name && name !== AgentTabs.TABS[n].key) &&
      said.indexOf(names[0]) >= 0 && said.indexOf('3') > 0,
    'G. ' + language + ' names each tab', names.join() + ' ' + said);
  });
  log.debug('Leaving checkLanguages().');
}

async function run(t) {
  log.debug('Entering run().');
  checkBar(t);
  checkShown(t);
  checkWaiting(t);
  checkColumn(t);
  checkTyped(t);
  await checkRuntime(t);
  checkLanguages(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'portal_agent_tabs',
  describe: 'The portal\'s Agents page: its tabs, what waits, old ' +
            'addresses, and what was typed in one of them',
  run: run
};
