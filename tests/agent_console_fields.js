// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_console_fields.js
//
// ===========================================================================
// WHAT A TEXT BOX OF DIRECTORY → AGENTS NAMES IS SEARCHED FOR (#3028).
//
// A person, a group, an application, a role, an agent, a delegation, a
// platform, a host, a SPIFFE ID, a policy or an operation is found by its
// name with the console's field search, and nobody has to know its id.
//
//   A. Every form of every page there is drawn, and each box a person types
//      in has a search, or is in FREE with the reason it has none. FREE has
//      no entry nothing needs. So a new box is noticed. The reader of the
//      forms is shown a box that is neither, and names it.
//   B. Each kind is asked of its own operation, five to a page, and its rows
//      are read: the name first, one row for one value, and a list that
//      could not be read is no empty one.
//   C. A search keeps the form it is in and no other form of the page, though
//      two of them post the same act.
//   D. A credential's reference is searched for as its kind says.
//   E. A new name is typed, and what is already there is shown under it.
//   G. An id has its name beside it: at once after Use, looked up on a page
//      that is opened with it or drawn again, and gone while it is typed
//      over. One that names nothing says so, and a failure is not that.
//   F. The two operations that are asked for it: the realm's operations, and
//      the platforms by a text, which without one answer as they always did.
// ===========================================================================

const AgentFinds = require('../admin-ui/web_agent_finds');
const AgentPeople = require('../admin-ui/web_agent_people');
const AgentsPage = require('../admin-ui/web_agents');
const HostsPage = require('../admin-ui/web_agent_hosts');
const HoldsPage = require('../admin-ui/web_agent_holds');
const PlatformsPage = require('../admin-ui/web_agent_platforms');
const ConsolePages = require('../admin-ui/web_pages');
const Runtime = require('../admin-ui/web_runtime');
const WebKit = require('../admin-ui/web_kit');
const HttpStatus = require('../common/http_status');
const errorCodes = require('../common/error_codes');
const agentsApi = require('../mgmt-api/agents_api');
const platformsApi = require('../mgmt-api/agent_platforms_api');
const VIEWS = require('./agent_catalogs').VIEWS;

const log = require('bunyan').createLogger({ name: 'agent_console_fields',
  level: process.env.LOG_LEVEL || 'info' });

const WORDS = 'somebody\'s own words';
const INSTANT = 'an instant';
const NEW_NAME = 'a new name; the ones that are there are shown as it is ' +
  'typed';
const OUTSIDE = 'an outside platform\'s own, which this realm does not have';
const HOST = 'an agent host\'s id, as the host\'s own page shows it (#3695)';

// The boxes that have no search, and why.
const FREE = {
  '/admin/agents': {
    q: 'the list\'s own search', displayName: NEW_NAME, purpose: WORDS,
    description: WORDS, expiresAt: INSTANT, validFrom: INSTANT,
    reason: WORDS, note: WORDS, pauseConditions: WORDS,
    pauseRules: 'a rule with its numbers, in the words of ' +
      'agent_pause_rules.ts',
    subject: OUTSIDE, tenant: OUTSIDE,
    ref: 'a certificate\'s thumbprint, on its rotation',
    attestation: 'the evidence itself', host: HOST,
    schema: 'the JSON Schema text itself, which no register lists' },
  '/admin/agents/new': { displayName: NEW_NAME, purpose: WORDS,
                         description: WORDS, expiresAt: INSTANT,
                         host: HOST },
  '/admin/agent-hosts': { q: 'the list\'s own search',
                          displayName: NEW_NAME },
  '/admin/agent-hosts/new': { displayName: NEW_NAME },
  '/admin/agent-delegations': { reason: WORDS },
  '/admin/agent-holds': { reason: WORDS },
  '/admin/agent-platforms': {
    name: NEW_NAME, issuer: OUTSIDE, tenantClaim: OUTSIDE,
    tenantValue: OUTSIDE, jwks: OUTSIDE, jwksUri: OUTSIDE,
    scopes: 'the words of a scope, which no register lists',
    rules: 'JSON, about claims the issuer states',
    agentLimit: 'a number', delegationDays: 'a number' },
  '/admin/agent-risk': { reason: WORDS }
};

const NEW_FIELDS = {
  '/admin/agents/new': 'agents', '/admin/agent-hosts/new': 'agentHosts' };

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

// The boxes of a page that a person types in and that have no search, and
// the ones whose search is there without the box it fills.
function typedOf(html) {
  log.debug('Entering typedOf().');
  const free = new Set();
  const lost = [];
  (html.match(/<form\b[\s\S]*?<\/form>/g) || []).forEach(function (form) {
    const boxes = (form.match(/<(?:input|textarea)\b[^>]*>/g) || [])
      .filter((tag) => /^<textarea/.test(tag) || !/ type="/.test(tag) ||
        / type="(?:text|url|email)"/.test(tag))
      .map((tag) => (/ name="([^"]*)"/.exec(tag) || ['', ''])[1]);
    const found = (form.match(/ name="fgfind\.[^"]*"/g) || []).map(
      (name) => AgentPeople.nameOf(name.slice(' name="fgfind.'.length, -1)));
    boxes.filter((name) => found.indexOf(name) < 0)
      .forEach((name) => free.add(name));
    lost.push(...found.filter((name) => boxes.indexOf(name) < 0));
  });
  log.debug('Leaving typedOf(). ' + free.size);
  return { free: Array.from(free).sort(), lost: lost };
}

function everyBox(t) {
  log.debug('Entering everyBox().');
  const credentials = ['oauth-client', 'certificate', 'spiffe',
                       'workload'].map((kind, i) => ({ id: 'c' + i,
    kind: kind, ref: 'r', status: 'active' }));
  const more = { '/admin/agents': [{ found: true, agent: { id: '1',
    lifecycle: 'active', credentials: credentials } }],
  '/admin/agent-holds': [{ filter: { agent: '1' }, hostsMore: true,
    hosts: [{ id: '1', displayName: '2', mayPlace: true }] }] };
  const paths = ConsolePages.PAGES.map((one) => one.path)
    .filter((path) => /^\/admin\/agent/.test(path));
  t.check(paths.length >= 10, 'A. the pages were found', paths.join(' '));
  paths.forEach(function (path) {
    const page = ConsolePages.PAGES.find((one) => one.path === path);
    const views = NEW_FIELDS[path] ? [{ createFields:
      require('../admin-core/create_forms').fieldsOf(NEW_FIELDS[path]) }]
      : (VIEWS[path] || []).concat(more[path] || []);
    const free = new Set();
    const lost = [];
    views.forEach(function (view) {
      const ctx = Object.assign({}, WebKit.context(view.query || {}, true),
                                { security: true });
      const said = typedOf(page.render(view, ctx));
      said.free.forEach((name) => free.add(name));
      lost.push(...said.lost);
    });
    t.check(views.length > 0, 'A. ' + path + ' has a view here');
    same(t, Array.from(free).sort(), Object.keys(FREE[path] || {}).sort(),
         'A. ' + path + ': each box is searched for, or has its reason here');
    same(t, lost, [], 'A. ' + path + ': each search fills a box');
  });
  same(t, typedOf('<form><input type="text" name="owner"></form>').free,
       ['owner'], 'A. a box with no search would be named');
  same(t, typedOf('<form><textarea name="host"></textarea></form>').free,
       ['host'], 'A. and so would a larger one');
  log.debug('Leaving everyBox().');
}

const ROWS = {
  agents: { id: 'a1', displayName: 'Clerk' },
  delegations: { id: 'd1', delegator: 'uid=ann', delegatorName: '',
                 delegate: 'urn:uuid:1', delegateName: 'Clerk',
                 state: 'active' },
  platforms: { id: 'p1', name: 'Partner', issuer: 'https://p.example' },
  issuers: { id: 'p1', name: 'Partner', issuer: 'https://p.example' },
  hosts: { id: 'h1', displayName: 'Gateway' },
  applications: { identifier: 'client-1', name: 'Orders' },
  roles: { name: 'builders', description: 'They build' },
  spiffe: { spiffeId: 'spiffe://x/one', hint: '' },
  policies: { name: 'agent-approval', description: 'Approvals' },
  operations: { operation: 'pay', class: 'consequential' },
  classes: { operation: 'pay', class: '' },
  federations: { id: 'f1', name: 'Partner' },
  groups: { dn: 'cn=Payers,dc=x', cn: 'Payers' },
  groupkeys: { dn: 'cn=Payers,dc=x', cn: 'Payers' },
  groupnames: { dn: 'cn=Payers,dc=x', cn: 'Payers' },
  usernames: { key: 'ann', name: 'Ann Ames' },
  devices: { id: 'dev-1', label: 'Laptop' }
};

const FOUND = {
  agents: ['a1', 'Clerk'], delegations: ['d1', 'uid=ann → Clerk (active)'],
  platforms: ['p1', 'Partner (https://p.example)'],
  issuers: ['https://p.example', 'Partner'], hosts: ['h1', 'Gateway'],
  applications: ['client-1', 'Orders'], roles: ['builders', 'They build'],
  spiffe: ['spiffe://x/one', ''], policies: ['agent-approval', 'Approvals'],
  operations: ['pay', 'consequential'], classes: ['pay=consequential', ''],
  federations: ['f1', 'Partner'],
  groups: ['cn=Payers,dc=x', 'Payers'],
  groupkeys: ['cn=payers,dc=x', 'Payers'],
  groupnames: ['Payers', ''],
  usernames: ['ann', 'Ann Ames'], devices: ['dev-1', 'Laptop']
};

function everyKind(t) {
  log.debug('Entering everyKind().');
  const asked = { query: 'a&b', page: 2 };
  same(t, AgentFinds.kinds().sort(), Object.keys(ROWS).sort(),
       'B. every kind is asked here');
  AgentFinds.kinds().forEach(function (kind) {
    const url = new URL(AgentFinds.path(kind, asked), 'https://sts.example');
    const list = AgentFinds.of(kind).list;
    const got = AgentFinds.found(kind, asked, {
      [list]: [ROWS[kind], ROWS[kind]],
      paging: { page: 2, pages: 3, total: 11 } });
    same(t, [url.searchParams.get('q'), url.searchParams.get('per'),
      url.searchParams.get(kind === 'roles' ? 'rolesPage' : 'page')],
    ['a&b', String(WebKit.FIND_PER_PAGE), '2'], 'B. ' + kind + ' by page');
    same(t, [got.rows.map((row) => [row.value, row.label]), got.page,
             got.pages, got.matched, got.failed],
         [[FOUND[kind]], 2, 3, 11, false], 'B. ' + kind + ', one row a value');
    const html = WebKit.fieldSearchOf('host', kind, got, '/admin/x',
      undefined, { word: AgentFinds.of(kind).word,
                   noun: AgentFinds.of(kind).noun });
    t.check(html.indexOf('value="host|' + WebKit.esc(FOUND[kind][0]) + '"') >=
      0 && html.indexOf('value="host|3"') >= 0 && html.indexOf(
      WebKit.esc(FOUND[kind][1])) >= 0, 'B. ' + kind + ' is drawn', html);
  });
  same(t, [null, {}].map((answer) => AgentFinds.found('hosts', asked, answer)
    .failed), [true, true], 'B. what could not be read is no empty list');
  same(t, AgentFinds.found('agents', asked, { agents: [ROWS.agents], page: 1,
    pages: 4, matched: 16 }).pages, 4, 'B. a list that pages beside its rows');
  log.debug('Leaving everyKind().');
}

const valuesOf = (html, name) => (html.match(new RegExp('<input type="text" ' +
  'name="' + name + '"[^>]*>', 'g')) || []).map((tag) =>
  / value="([^"]*)"/.exec(tag)[1]).filter(Boolean);

function drafts(t) {
  log.debug('Entering drafts().');
  const found = { kind: 'operations', query: '', page: 1, pages: 1,
                  matched: 0, rows: [], failed: false };
  const press = (before, fields, attribute, add) => AgentPeople.stateAfter(
    before, fields, { attribute: attribute, add: add || '' },
    add ? null : found);
  const agent = { id: 'a', owner: 'uid=own', sponsor: 'uid=sam',
    lifecycle: 'active', forbiddenOperations: ['delete'], credentials: [
      { id: 'c1', kind: 'oauth-client', ref: 'x', status: 'active' },
      { id: 'c2', kind: 'oauth-client', ref: 'y', status: 'active' }] };
  const ctx = Object.assign({}, WebKit.context({}, true), { security: true });
  const draw = (state) => AgentsPage.render({ found: true, agent: agent,
                                              state: state }, ctx);
  let state = press(null, { action: 'update', validFrom: '2027',
    forbiddenOperations: ['delete', ''] }, 'forbiddenOperations', 'pay');
  let html = draw(state);
  same(t, [valuesOf(html, 'forbiddenOperations'), valuesOf(html, 'owner'),
           /name="validFrom"[^>]* value="2027"/.test(html)],
       [['delete', 'pay'], ['uid=own'], true],
       'C. a choice is added to its list, and the people keep theirs');
  state = press(state, { action: 'update', owner: 'uid=new' }, 'sponsor',
                'uid=kim');
  html = draw(state);
  same(t, [valuesOf(html, 'forbiddenOperations'), valuesOf(html, 'owner'),
           valuesOf(html, 'sponsor')],
       [['delete', 'pay'], ['uid=new'], ['uid=kim']],
       'C. and a choice among the people keeps the limits');
  state = press(null, { action: 'rotateCredential', credential: 'c2',
                        ref: '' }, 'client.c2', 'client-9');
  same(t, valuesOf(draw(state), 'ref'), ['client-9'],
       'C. a rotation\'s choice is in the form of that credential alone');
  const host = { id: 'h', displayName: 'One', owners: ['uid=own'],
                 roles: ['old'], spiffeIds: [], clientId: 'c' };
  state = press(null, { action: 'update', host: 'h', displayName: 'Typed',
    clientId: 'c', roles: ['old', ''], spiffeIds: ['', ''] }, 'roles',
  'builders');
  html = HostsPage.render({ ok: true, host: host, state: state }, ctx);
  same(t, [valuesOf(html, 'roles'), valuesOf(html, 'owners'),
           html.indexOf('value="Typed"') >= 0],
       [['old', 'builders'], ['uid=own'], true],
       'C. a host\'s settings, and its owners in their own form');
  state = press(null, { action: 'register', name: 'New', audiences: ['x'] },
                'host', 'h1');
  html = PlatformsPage.render({ platforms: [], state: state }, ctx);
  same(t, [valuesOf(html, 'host'), valuesOf(html, 'audiences')],
       [['h1'], ['x']], 'C. an outside platform\'s host');
  const chosen = (one) => (/<select[^>]*name="binding"[\s\S]*?<\/select>/
    .exec(one)[0].match(/value="[a-z]+" selected/g) || []);
  same(t, [chosen(html), chosen(PlatformsPage.render({ platforms: [
    { id: 'p', profile: 'wag', binding: 'request' }] },
  Object.assign({}, ctx, { query: { platform: 'p' } })))],
  [['value="assertion" selected'], ['value="request" selected']],
  'C. a new platform is proposed as one whose assertions name their key, ' +
    'and a registered one keeps what it has');
  const many = (more) => HoldsPage.render({ filter: { agent: 'a' },
    hostsMore: more, hosts: [{ id: 'h1', displayName: 'One',
                               mayPlace: true }] }, ctx);
  same(t, [/<select id="hold-host"/, /name="fgfind\.hostId"/].map((one) =>
    [one.test(many(false)), one.test(many(true))]),
  [[true, false], [false, true]],
  'C. the host of a hold is chosen, and searched for when there are more');
  log.debug('Leaving drafts().');
}

// A runtime that asks `answers` and draws nothing.
function runtimeOf(answers, more) {
  log.debug('Entering runtimeOf().');
  const rt = Object.assign(Object.create(Runtime.prototype), {
    names: new Map(), prefix: '', asked: [],
    view: { json: {} }, t: WebKit.context().t,
    env: { document: { getElementById: () => null } },
    drawView: () => undefined,
    apiJson: function (method, path) {
      rt.asked.push(path);
      return Promise.resolve({ status: HttpStatus.OK, json: answers });
    } }, more);
  log.debug('Leaving runtimeOf().');
  return rt;
}

async function references(t) {
  log.debug('Entering references().');
  const got = [];
  for (const kind of ['oauth-client', 'spiffe', 'certificate']) {
    const rt = runtimeOf({ applications: [], entries: [] });
    await rt.agentPeopleSearch({ action: 'issueCredential', kind: kind,
      fgsearch: 'ref', 'fgfind.ref': 'x' });
    const find = rt.view.json.state.finds.ref;
    got.push([rt.asked.map((path) => path.split('?')[0]).join(' '),
              find.rows.length, find.failed]);
  }
  same(t, got, [['/admin-api/applications', 0, false],
    ['/admin-api/spiffe/entries', 0, false], ['', 0, false]],
  'D. a client, a SPIFFE ID, and a thumbprint nothing lists');
  log.debug('Leaving references().');
}

// A search draws its page again and leaves the reader where they were, also
// when the browser scrolls to the fragment after the drawing.
async function samePlace(t) {
  log.debug('Entering samePlace().');
  const later = [];
  const win = { scrollX: 0, scrollY: 1200,
    scrollTo: (x, y) => { win.scrollY = y; },
    requestAnimationFrame: (fn) => later.push(fn) };
  const rt = runtimeOf({ applications: [], entries: [] }, {
    env: { window: win, document: { getElementById: () => null } },
    drawView: () => { win.scrollY = 40; } });
  await rt.agentPeopleSearch({ action: 'issueCredential',
    kind: 'oauth-client', fgsearch: 'ref', 'fgfind.ref': 'x' });
  const drawn = win.scrollY;
  win.scrollY = 40;
  later.forEach((fn) => fn());
  same(t, [drawn, win.scrollY], [1200, 1200],
       'F. a search leaves the reader where they were on the page');
  log.debug('Leaving samePlace().');
}

async function newNames(t) {
  log.debug('Entering newNames().');
  const lines = [];
  const waits = [];
  const rt = runtimeOf({ hosts: [{ id: '1', displayName: 'Gateway' },
                                 { id: '2', displayName: 'Mine' }] },
  { env: { window: { setTimeout: (fn) => waits.push(fn) },
    document: { createElement: () => ({ setAttribute: () => undefined,
      classList: { contains: () => true } }) } } });
  const box = { value: 'gat', defaultValue: 'Mine', nextElementSibling: null,
    getAttribute: (name) => (name === 'data-existing' ? 'hosts' : null),
    insertAdjacentElement: (where, line) => {
      lines.push(line);
      box.nextElementSibling = line;
    } };
  rt.showExisting(box);
  box.value = 'gate';
  rt.showExisting(box);
  await Promise.all(waits.splice(0).map((fn) => fn()));
  same(t, [rt.asked.length, lines.length,
           lines[0].textContent.indexOf('Gateway') >= 0,
           lines[0].textContent.indexOf('Mine') >= 0],
       [1, 1, true, false],
       'E. asked once when the typing rests, and its own name is not one');
  box.value = 'g';
  rt.showExisting(box);
  await Promise.all(waits.splice(0).map((fn) => fn()));
  same(t, [rt.asked.length, lines[0].textContent], [1, ''],
       'E. one letter asks nothing');
  rt.showExisting({ value: 'gate', getAttribute: () => null });
  same(t, waits.length, 0, 'E. and no other box asks');
  log.debug('Leaving newNames().');
}

// A box that holds an id, as the runtime finds it on the page.
function idBox(token, value, more) {
  log.debug('Entering idBox().');
  const line = { textContent: 'before', className: '',
                 classList: { contains: (name) => name === 'fg-named' } };
  log.debug('Leaving idBox().');
  return Object.assign({ value: value, nextElementSibling: line, line: line,
    getAttribute: (name) => (name === 'data-named' ? token : null) }, more);
}

async function names(t) {
  log.debug('Entering names().');
  const drawn = (token, value) => AgentPeople.cell(WebKit.context().t, token,
    'Label', value, '/admin/x', {}, '');
  const line = /data-named="([^"]*)"[^>]*><span class="fg-named"/;
  same(t, ['agent', 'delegation', 'platform', 'host', 'hostId', 'clientId',
    'audiences', 'federation', 'forbiddenResources', 'ref', 'client.c1',
    'issuer'].filter((token) => (line.exec(drawn(token, 'x')) ||
      [])[1] !== token), [], 'G. each box of an id has a line for its name');
  same(t, ['roles', 'policy', 'operations', 'owner'].filter((token) =>
    line.test(drawn(token, 'x'))), [], 'G. and what is a name has none');

  const page = (...boxes) => ({ querySelectorAll: () => boxes });
  const two = { agents: [{ id: 'a10', displayName: 'Other' },
                         { id: 'a1', displayName: 'Payroll assistant' }] };
  const rt = runtimeOf(two);
  const box = idBox('agent', 'a1');
  await rt.nameFields(page(box, idBox('agent', '')));
  await rt.nameFields(page(box));
  same(t, [box.line.textContent, box.value, rt.asked],
       ['Payroll assistant', 'a1', ['/admin-api/agents?q=a1&per=100']],
       'G. a page opened with an id names it, and asks once');
  rt.forgetName(box);
  same(t, box.line.textContent, '', 'G. no name while it is typed over');
  box.value = 'gone';
  await rt.nameFields(null, box);
  same(t, [box.line.textContent, box.line.className],
       ['Nothing in this realm has this id.', 'fg-named state-none'],
       'G. an id that names nothing says so');
  const failing = [null, { agents: [], paging: { pages: 2 } }];
  for (const said of failing) {
    const bad = runtimeOf(said);
    const lost = idBox('agent', 'a1');
    await bad.nameFields(page(lost));
    same(t, [lost.line.textContent, bad.names.size],
         ['Its name could not be looked up.', 0],
         'G. one that could not be looked up says that, and is asked again');
  }
  const late = idBox('agent', 'a1', { isConnected: false });
  await runtimeOf(two).nameFields(
    page(late));
  same(t, late.line.textContent, 'before',
       'G. an answer for a page that is gone writes nothing');

  const use = runtimeOf(two);
  await use.agentPeopleSearch({ fgsearch: 'agent', 'fgfind.agent': 'pay' });
  await use.agentPeopleSearch({ fgadd: 'agent|a1' });
  const chosen = idBox('agent', 'a1');
  use.nameFields(page(chosen));
  same(t, [chosen.line.textContent, use.asked.length],
       ['Payroll assistant', 1], 'G. after Use it is there at once');
  const ref = idBox('ref', 'c-1', { form: { elements: {
    kind: { value: 'oauth-client' } } } });
  const clients = runtimeOf({ applications: [{ identifier: 'c-1',
    name: 'Orders' }] });
  await clients.nameFields(page(ref));
  const known = ref.line.textContent;
  ref.form.elements.kind.value = 'certificate';
  await clients.nameFields(page(ref));
  same(t, [known, ref.line.textContent, clients.asked.length],
       ['Orders', '', 1], 'G. a credential\'s reference, as its kind says');
  log.debug('Leaving names().');
}

// What an operation answers.
function answer(routes, path, query) {
  log.debug('Entering answer(). ' + path);
  const out = {};
  const res = { locals: {}, set: () => res, type: () => res,
    status: (code) => {
      out.status = code;
      return res;
    },
    send: (text) => {
      out.body = JSON.parse(text);
      return res;
    } };
  routes.find((row) => row.method === 'GET' && row.path === path)
    .handler({ method: 'GET', query: query }, res);
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving answer(). ' + out.status);
  return out;
}

function operations(t) {
  log.debug('Entering operations().');
  const path = '/admin-api/agent-operations';
  const said = { classes: [{ from: 'realm', operation: 'read', of: 'read' },
    { from: 'realm', operation: 'Pay', of: 'consequential' }],
  forbidden: { operations: ['pay', 'delete'], resources: [] } };
  const api = (read) => new agentsApi.AgentsApi(Object.assign(
    agentsApi.AgentsApi.defaultDeps(), { operations: read })).buildRoutes();
  const all = answer(api(() => said), path, {});
  same(t, all.body.operations, [
    { operation: 'delete', class: '', forbidden: true },
    { operation: 'Pay', class: 'consequential', forbidden: true },
    { operation: 'read', class: 'read', forbidden: false }],
  'F. the realm\'s operations, each once, without the case');
  const page = answer(api(() => said), path, { per: '2', page: '2' }).body;
  same(t, [page.operations.map((one) => one.operation), page.paging.total,
    answer(api(() => said), path, { q: 'PA' }).body.operations.length],
  [['read'], 3, 1], 'F. by page, and by a text');
  const bad = answer(api(function () {
    throw new Error('unreadable');
  }), path, {});
  same(t, [bad.status, bad.code, bad.body.ok],
       [HttpStatus.SERVICE_UNAVAILABLE, 'STS-AGENT-0832', false],
       'F. lists that cannot be read are no empty list');

  const rows = ['One', 'Two', 'Three'].map((name) => ({ id: 'p-' + name,
    name: name, issuer: 'https://' + name + '.example', tenantValue: '' }));
  const routes = new platformsApi.AgentPlatformsApi(Object.assign(
    platformsApi.AgentPlatformsApi.defaultDeps(), {
      loadPlatforms: () => ({ list: () => rows, view: (one) => one })
    })).buildRoutes();
  const ask = (query) => answer(routes, '/admin-api/agent-platforms', query);
  const names = (query) => ask(query).body.platforms.map((one) => one.name);
  same(t, [names({}), Object.keys(ask({}).body), names({ q: 'THREE.ex' }),
           names({ per: '2', page: '2' }), names({ q: 'none' }),
           ask({ per: '2' }).body.paging.pages],
       [['One', 'Two', 'Three'], ['ok', 'platforms'], ['Three'], ['Three'],
        [], 2], 'F. platforms by a text and by page, or all as before');
  log.debug('Leaving operations().');
}

async function run(t) {
  log.debug('Entering run().');
  everyBox(t);
  everyKind(t);
  drafts(t);
  await references(t);
  await newNames(t);
  await samePlace(t);
  await names(t);
  operations(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_console_fields',
  describe: 'every box of the console\'s agent pages that names something ' +
            'is searched for, or has its reason here (#3028)',
  run: run
};
