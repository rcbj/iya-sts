// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_portal_pages.js
//
// ===========================================================================
// APPROVAL TASKS, NOTIFICATIONS AND AGENT HOSTS (#3028), in process.
//
// The account handlers and the page renderers, not a scan of the
// source. Tasks and notifications are separate lists, twenty rows a
// page, and a row for somebody else is not on them. An operator who
// sends operators is refused, and the stored list stays. Removing the
// last owner is refused, and the stored owner stays. A claimed role,
// an email, a security-administrator policy and a rename are not
// authority. An agent DN does not administer.
// ===========================================================================

delete process.env.CONFIG_FILE;

const agents = require('../common/agents');
const hosts = require('../common/agent_hosts');
const ldap = require('../ldap/ldap_server');
const HttpStatus = require('../common/http_status');
const errorCodes = require('../common/error_codes');
const approvals = require('../portal/portal_agent_approvals');
const hostPages = require('../portal/portal_agent_hosts');
const PortalPages = require('../portal/web_portal_pages');
const OwnedPages = require('../portal/web_owned');

const log = require('bunyan').createLogger({
  name: 'agent_portal_pages',
  level: process.env.LOG_LEVEL || 'info'
});

// Real entries, made in `run()`: who a person is comes from the directory.
const STAMP = require('crypto').randomBytes(3).toString('hex');
let ALICE = '';
let BOB = '';
let OP = '';
let DUTY = '';
let OTHER = '';
let AGENT = '';
const ADMIN = 'uid=the-admin,ou=users,dc=example,dc=com';

const NOT_PORTAL = 'Creating, deleting, and renaming a host are ' +
  'not done from the portal.';
const STANDING = 'Only a security administrator can set standing ' +
  'approval.';
const NOT_ADMIN = 'An agent does not administer the register.';
const OP_OPERATORS = 'An operator cannot change the operators.';
const LAST_OWNER = 'The last owner cannot be removed.';
const NAME_CALLER = 'Name the caller.';
const NO_HOST = 'No such host.';

function translator() {
  log.debug('Entering translator().');
  const t = {
    html: function (key, values) {
      log.debug('Entering html().');
      // As the real one: what a value holds is escaped.
      const text = key + (values ? ' ' + JSON.stringify(values)
        .replace(/</g, '&lt;') : '');
      log.debug('Leaving html().');
      return text;
    },
    text: function (key, values) {
      log.debug('Entering text().');
      log.debug('Leaving text().');
      return t.html(key, values);
    },
    date: function (ms) {
      log.debug('Entering date().');
      log.debug('Leaving date().');
      return 'at ' + new Date(ms).toISOString();
    }
  };
  log.debug('Leaving translator().');
  return t;
}

function draw(path, view, query) {
  log.debug('Entering draw().');
  const html = PortalPages.render(path, view, {
    t: translator(),
    query: query || {}
  });
  log.debug('Leaving draw().');
  return html;
}

function countRows(html) {
  log.debug('Entering countRows().');
  const found = String(html || '').match(/class="agent-row"/g);
  const n = found ? found.length : 0;
  log.debug('Leaving countRows().');
  return n;
}

function door() {
  log.debug('Entering door().');
  const bag = { status: 0, body: null, code: '' };
  const ctx = {
    BASE: '/account-api',
    PORTAL: '/portal',
    errorCodes: errorCodes,
    // The person's own language, as `account_api.ts` finds it.
    translatorFor: function (username) {
      log.debug('Entering translatorFor().');
      log.debug('Leaving translatorFor().');
      return {
        text: function (key) {
          log.debug('Entering text().');
          log.debug('Leaving text().');
          return key + ' for ' + username;
        }
      };
    },
    json: function (res, status, body) {
      log.debug('Entering json().');
      bag.status = status;
      bag.body = body;
      log.debug('Leaving json().');
      return body;
    },
    refuse: function (res, status, code, errors) {
      log.debug('Entering refuse().');
      errorCodes.mark(res, code);
      bag.status = status;
      bag.code = code;
      const said = Array.isArray(errors) ? errors : [String(errors)];
      bag.body = { ok: false, errors: said };
      log.debug('Leaving refuse().');
      return bag.body;
    }
  };
  log.debug('Leaving door().');
  return { bag: bag, ctx: ctx };
}

function person(username) {
  log.debug('Entering person().');
  const real = username && username.indexOf('=') < 0 ?
    username + '-' + STAMP : username;
  const caller = {
    username: real,
    sub: real,
    realm: 'default',
    clientId: 'sts-user-portal',
    scopes: ['account:manage']
  };
  log.debug('Leaving person().');
  return caller;
}

function personOf(name) {
  log.debug('Entering personOf().');
  const username = name + '-' + STAMP;
  const made = ldap.createUser(username, { invent: false, attributes: {
    cn: username, givenName: name, sn: 'Portal',
    mail: username + '@example.test' } });
  log.debug('Leaving personOf().');
  return String(made.dn || '');
}

function people(t) {
  log.debug('Entering people().');
  ALICE = personOf('alice');
  BOB = personOf('bob');
  OP = personOf('op');
  OTHER = personOf('other');
  personOf('gina');
  personOf('carol');
  const group = ldap.createGroup('duty-' + STAMP,
    { members: ['gina-' + STAMP] });
  DUTY = ldap.groupDnFor('duty-' + STAMP);
  const agent = agents.act('create', { owner: 'alice-' + STAMP,
    sponsor: 'alice-' + STAMP, purpose: 'pages' }, 'the-admin');
  AGENT = agent.ok ? agent.agent.dn : '';
  t.check(!!(ALICE && BOB && OP && OTHER && AGENT && group),
    'fixture: the people, a group and an agent', JSON.stringify(agent));
  log.debug('Leaving people().');
}

const AUDITED = [];

function portalHosts(store) {
  log.debug('Entering portalHosts().');
  const mod = new hostPages.PortalAgentHosts({
    log: log,
    hosts: function () {
      log.debug('Entering hosts().');
      log.debug('Leaving hosts().');
      return store;
    },
    agents: function () {
      return { principal: function (name) {
        return name.indexOf('=') > 0 ? { kind: 'person', dn: name }
          : { kind: 'none', dn: '' };
      } };
    },
    audit: function () {
      return { audit: function (row) {
        AUDITED.push(row);
      } };
    },
    errorCodes: errorCodes
  });
  log.debug('Leaving portalHosts().');
  return mod;
}

function operation(mod, ctx, method, path) {
  log.debug('Entering operation().');
  const ops = mod.accountOperations(ctx);
  const found = ops.filter(function (one) {
    return one.method === method && one.path === path;
  })[0];
  log.debug('Leaving operation().');
  return found;
}

function call(op, bag, caller, input) {
  log.debug('Entering call().');
  bag.status = 0;
  bag.body = null;
  bag.code = '';
  op.handler({ query: input.query, body: input.body }, {}, caller, input);
  log.debug('Leaving call().');
  return bag.body;
}

// The same of the approvals, which may ask the other cells first.
async function listed(op, bag, caller, input) {
  log.debug('Entering listed().');
  bag.body = null;
  await op.handler({ query: input.query, body: input.body },
    { set: function () {} }, caller, input);
  log.debug('Leaving listed().');
  return bag.body;
}

function adminCaller() {
  log.debug('Entering adminCaller().');
  const caller = {
    dn: ADMIN,
    name: 'admin',
    administrator: true,
    groups: [],
    realm: 'default'
  };
  log.debug('Leaving adminCaller().');
  return caller;
}

let hostsMade = 0;

// Each host names an application of its own (#3521), from the store's
// register, in which every identifier is one.
function makeHost(store, name, owners, operators) {
  log.debug('Entering makeHost().');
  hostsMade += 1;
  const made = store.create(adminCaller(), {
    displayName: name,
    owners: owners,
    operators: operators || [],
    application: 'portal-host-' + hostsMade,
    roles: ['reader']
  });
  log.debug('Leaving makeHost().');
  return made;
}

function freshStore() {
  log.debug('Entering freshStore().');
  const store = new hosts.constructor(
    hosts.constructor.localStores());
  log.debug('Leaving freshStore().');
  return store;
}

// One transaction as `waitingFor()` answers it. The payee is hostile text.
// One request, asked a second after the one numbered before it: the page is
// oldest first.
function waiting(id) {
  log.debug('Entering waiting().');
  const second = String(Number(id.split('-')[1]) || 0).padStart(2, '0');
  log.debug('Leaving waiting().');
  return { id: id, state: id === 'task-1' ? 'approved' : 'pending',
    agentId: 'urn:uuid:44444444-4444-4444-8444-444444444444',
    agents: ['urn:uuid:33333333-3333-4333-8333-333333333333',
             'urn:uuid:44444444-4444-4444-8444-444444444444'],
    relationshipId: 'rel-' + id, sessionId: 'session-' + id,
    subject: 'uid=alice', approval: 'webauthn', transactionId: 'pay-' + id,
    operation: 'act-' + id, resource: 'res-' + id,
    details: [{ name: 'note', value: '<i>' + id + '</i>' }],
    payee: '<b>Acme</b>', amount: '12.50', currency: 'EUR',
    scopes: ['pay'], audiences: ['https://bank.example'], risk: 'LOW',
    answeredBy: '', at: '2026-12-23T10:00:' + second + 'Z',
    expiresAt: '2026-12-23T11:00:00Z' };
}

function countTasks(html) {
  log.debug('Entering countTasks().');
  log.debug('Leaving countTasks().');
  return html.split('class="card agent-approval"').length - 1;
}

// Who asks, from the register, apart from what the agent wrote.
function whoAsks(t, paging) {
  log.debug('Entering whoAsks().');
  const page = function (agents) {
    return draw('/portal/agent-approvals', { kind: 'tasks', paging: paging,
      rows: [Object.assign({}, waiting('task-y'), { agents: agents })] }, {});
  };
  const field = function (html, name) {
    const at = html.indexOf('data-field="' + name + '">');
    return at < 0 ? '' : html.slice(at + name.length + 14)
      .split('</td>')[0];
  };
  const helper = { id: 'urn:uuid:3', name: '<b>Helper' };
  const through = page([helper, { id: 'urn:uuid:4', name: '' }]);
  t.check(field(through, 'agent') === '&lt;b&gt;Helper (urn:uuid:3)' &&
    field(through, 'through') === 'urn:uuid:4',
  '1b. the agent that acts for the person, and whom it went through',
  through.slice(0, 2500));
  t.equal(field(page([helper]), 'through'), '',
    '1b. one that asks by itself went through nobody');
  const checked = through.split('class="agent-checked"')[1] || '';
  const claimed = checked.split('class="agent-claimed"');
  const both = function (part, names) {
    return names.filter(function (name) {
      return String(part).indexOf('data-field="' + name + '"') >= 0;
    }).join();
  };
  const KNOWN = ['agent', 'through', 'for', 'operation', 'resource',
                 'scopes', 'where', 'delegation', 'session', 'risk'];
  const SAID = ['transaction', 'payee', 'amount', 'currency'];
  t.check(both(claimed[0], KNOWN) === KNOWN.join() &&
    both(claimed[0], SAID) === '' && both(claimed[1], SAID) === SAID.join() &&
    both(claimed[1], KNOWN) === '',
  '1b. what the agent wrote is apart from what this service knows',
  through.slice(0, 2500));
  log.debug('Leaving whoAsks().');
}

async function lists(t) {
  log.debug('Entering lists().');
  const held = { ['alice-' + STAMP]: [],
    ['bob-' + STAMP]: [waiting('task-bob')] };
  const book = new approvals.PortalAgentApprovals(Object.assign(
    approvals.PortalAgentApprovals.defaultDeps(), {
      approvals: function () {
        return { waitingFor: function (name) {
          return held[name] || [];
        }, offer: function () {
          return null;
        } };
      },
      standing: function () {
        return { listFor: function () {
          return [];
        } };
      }
    }));
  let i = 0;
  for (i = 0; i < 25; i += 1) {
    held['alice-' + STAMP].push(waiting('task-' + i));
  }
  const opened = door();
  const tasks = operation(book, opened.ctx, 'GET',
    '/account-api/agent-approvals');
  t.check(!!tasks && tasks.mirrors === 'GET /portal/agent-approvals' &&
    tasks.operationId === 'getAgentApprovalTasks',
    '1a. the tasks are an account operation of their own',
    JSON.stringify(tasks && tasks.path));
  const page1 = await listed(tasks, opened.bag, person('alice'),
    { query: { page: '1' }, body: {} });
  const html1 = draw('/portal/agent-approvals', page1, { page: '1' });
  t.check(page1 && page1.rows.length === 20 &&
    page1.paging.per === 20 && page1.paging.total === 25 &&
    page1.paging.pages === 2 && page1.paging.page === 1 &&
    page1.kind === 'tasks' && countTasks(html1) === 20 &&
    html1.indexOf('portalAgents.approvals.heading') >= 0 &&
    html1.indexOf('data-id="task-0"') >= 0 &&
    html1.indexOf('data-id="task-19"') >= 0 &&
    html1.indexOf('data-id="task-20"') < 0 &&
    html1.indexOf('data-id="task-bob"') < 0,
    '1b. approval tasks draw twenty rows, and not the next page',
    JSON.stringify(page1 && page1.paging));
  ['pay-task-0', 'act-task-0', 'res-task-0', 'rel-task-0',
   'session-task-0', 'https://bank.example',
   'urn:uuid:44444444-4444-4444-8444-444444444444', 'LOW', 'uid=alice']
    .forEach(function (text) {
      t.check(html1.indexOf(text) >= 0, '1b. a task shows ' + text);
    });
  const plain = Object.assign({}, waiting('task-x'));
  ['payee', 'amount', 'currency'].forEach(function (name) {
    delete plain[name];
  });
  const other = draw('/portal/agent-approvals', { kind: 'tasks',
    rows: [plain], paging: page1.paging }, {});
  t.check(other.indexOf('act-task-x') >= 0 &&
    other.indexOf('res-task-x') >= 0 &&
    other.indexOf('data-field="payee"') < 0 &&
    other.indexOf('data-field="amount"') < 0,
  '1b. an action that is no payment is drawn with no payment line');
  t.check(other.indexOf('data-detail="note">&lt;i&gt;task-x') >= 0,
    '1b. and its details as they were sent, escaped', other.slice(0, 1500));
  t.check(html1.indexOf('<b>Acme') < 0, '1b. and escapes what an agent sent');
  whoAsks(t, page1.paging);
  t.check(html1.split('data-act="approve"').length === 20 &&
    html1.split('data-act="deny"').length === 21,
  '1b. one already approved can only be withdrawn');
  t.check(html1.split('data-act="deny-end"').length === 21 &&
    html1.split('name="endSession" value="yes"').length === 21,
  '1b. each with a choice of its own that ends the session');
  // What the runtime hands the page when its read was refused or failed.
  ['/portal/agent-approvals', '/portal/agent-notifications'].forEach(
    function (path) {
      [{ ok: false, errors: ['No.'] }, {}, null].forEach(function (view) {
        const unread = draw(path, view, {});
        t.check(unread.indexOf('portalAgents.approvals.unread') >= 0 &&
          unread.indexOf('portalAgents.approvals.empty') < 0,
        '1b. ' + path + ' given ' + JSON.stringify(view) + ' says that it ' +
          'could not be read, never that nothing waits', unread);
      });
    });
  t.check(draw('/portal/agent-approvals', { kind: 'tasks', rows: [] }, {})
    .indexOf('portalAgents.approvals.empty') >= 0,
  '1b. a list that was read and is empty says so');
  const page2 = await listed(tasks, opened.bag, person('alice'),
    { query: { page: '2' }, body: {} });
  const html2 = draw('/portal/agent-approvals', page2, { page: '2' });
  t.check(page2 && page2.rows.length === 5 &&
    page2.paging.per === 20 && page2.paging.page === 2 &&
    countTasks(html2) === 5 &&
    html2.indexOf('data-id="task-20"') >= 0 &&
    html2.indexOf('data-id="task-24"') >= 0 &&
    html2.indexOf('data-id="task-0"') < 0 &&
    html2.indexOf('data-id="task-bob"') < 0,
    '1c. the second page of tasks is the five that remain',
    JSON.stringify(page2 && page2.rows.map(function (row) {
      return row.id;
    })));
  // What a person was told is `tests/agent_notices.js`'s; here, the page.
  const notesHtml = draw('/portal/agent-notifications', { kind: 'notices',
    rows: [{ id: 'note-1', kind: 'hold-placed', ref: 'h', at: '',
             summary: 'A <b>hold</b>' }],
    paging: { page: 1, pages: 1, per: 20, total: 1 } }, { page: '1' });
  t.check(countRows(notesHtml) === 1 &&
    notesHtml.indexOf('portalAgents.notices.heading') >= 0 &&
    notesHtml.indexOf('portalAgents.approvals.heading') < 0 &&
    notesHtml.indexOf('<b>') < 0,
    '1d. notifications are drawn as their own list, and escaped',
    notesHtml);
  const bob = await listed(tasks, opened.bag, person('bob'),
    { query: {}, body: {} });
  const nobody = await listed(tasks, opened.bag, person(''),
    { query: {}, body: {} });
  t.check(bob && bob.paging.total === 1 && bob.rows.length === 1 &&
    bob.rows[0].id === 'task-bob' &&
    nobody && nobody.ok === false && !nobody.rows,
    '1e. a list is the signed-in person, and nobody else',
    JSON.stringify([bob && bob.paging, nobody && nobody.paging]));
  const tasksPage = PortalPages.find('/portal/agent-approvals');
  const notesPage = PortalPages.find('/portal/agent-notifications');
  const hostPage = PortalPages.find('/portal/agent-hosts');
  const onePage = PortalPages.find('/portal/agent-hosts/host');
  t.check(!!tasksPage &&
    tasksPage.operation === '/account-api/agent-approvals' &&
    !!notesPage &&
    notesPage.operation === '/account-api/agent-notifications' &&
    !!hostPage && hostPage.operation === '/account-api/agent-hosts' &&
    !!onePage &&
    onePage.operation === '/account-api/agent-hosts/host' &&
    !!PortalPages.find('/portal/ciba') &&
    !!PortalPages.find('/portal/access-requests') &&
    OwnedPages.PAGES.length === 4,
    '1f. the four pages are registered, and CIBA and access ' +
    'requests stay where they are',
    [tasksPage && tasksPage.path, notesPage && notesPage.path,
      hostPage && hostPage.path, onePage && onePage.path].join(' '));
  log.debug('Leaving lists().');
}

function hostList(t) {
  log.debug('Entering hostList().');
  const store = freshStore();
  const mod = portalHosts(store);
  const opened = door();
  const ids = [];
  let failed = null;
  let n = 0;
  for (n = 0; n < 21; n += 1) {
    const made = makeHost(store, 'Alice ' + n, [ALICE], []);
    if (!made || made.ok !== true) {
      failed = made;
      break;
    }
    ids.push(made.host.id);
  }
  const bob = makeHost(store, 'Bob host', [BOB], []);
  const list = operation(mod, opened.ctx, 'GET',
    '/account-api/agent-hosts');
  const page1 = call(list, opened.bag, person('alice'),
    { query: { page: '1' }, body: {} });
  const html = draw('/portal/agent-hosts', page1, { page: '1' });
  const page2 = call(list, opened.bag, person('alice'),
    { query: { page: '2' }, body: {} });
  const bobView = call(list, opened.bag, person('bob'),
    { query: {}, body: {} });
  const bobId = bob && bob.ok === true ? bob.host.id : '';
  t.check(!failed && ids.length === 21 && bob && bob.ok === true &&
    page1 && page1.kind === 'hosts' && page1.rows.length === 20 &&
    page1.paging.per === 20 && page1.paging.total === 21 &&
    page1.paging.pages === 2 && countRows(html) === 20 &&
    html.indexOf('portalAgents.hosts.heading') >= 0 &&
    html.indexOf('data-id="' + ids[20] + '"') < 0 &&
    html.indexOf('data-id="' + bobId + '"') < 0 &&
    page2 && page2.rows.length === 1 &&
    page2.rows[0].id === ids[20] &&
    page2.paging.per === 20 &&
    bobView && bobView.paging.total === 1 &&
    bobView.rows[0].id === bobId,
    '2. agent hosts are twenty a page, and only the ones that are yours',
    failed ? JSON.stringify(failed) :
      JSON.stringify(page1 && page1.paging));
  log.debug('Leaving hostList().');
}

function rules(t) {
  log.debug('Entering rules().');
  // The register itself: what a caller is to a host is read from there.
  const store = hosts;
  const mod = portalHosts(store);
  const opened = door();
  const made = makeHost(store, 'Gateway', [ALICE], [OP]);
  if (!made || made.ok !== true) {
    t.bad('the host was not created', JSON.stringify(made));
    log.debug('Leaving rules().');
    return;
  }
  const id = made.host.id;
  const post = operation(mod, opened.ctx, 'POST',
    '/account-api/agent-hosts/host');
  const get = operation(mod, opened.ctx, 'GET',
    '/account-api/agent-hosts/host');
  t.check(!!post &&
    post.mirrors === 'POST /portal/agent-hosts/host' &&
    post.operationId === 'updateAgentHost' &&
    !!get && get.mirrors === 'GET /portal/agent-hosts/host',
    '3a. the host page posts to its account operation',
    post && post.path);
  const opTry = call(post, opened.bag, person('op'), {
    query: {},
    body: { id: id, role: 'owner', operators: [OTHER] }
  });
  const afterOp = store.get(id);
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0251' && opTry && opTry.ok === false &&
    opTry.errors && opTry.errors[0] === OP_OPERATORS &&
    afterOp.ok === true && afterOp.host.operators.length === 1 &&
    afterOp.host.operators[0] === OP &&
    afterOp.host.roles.length === 1 &&
    afterOp.host.roles[0] === 'reader',
    '3b. an operator who sets operators is refused',
    JSON.stringify(opTry));
  const opRoles = call(post, opened.bag, person('op'), {
    query: {}, body: { id: id, roles: ['writer'] }
  });
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0581' && opRoles.errors[0] ===
    'An operator cannot change the roles.' &&
    store.get(id).host.roles.join() === 'reader',
    '3b. and so is one who sets the roles', JSON.stringify(opRoles));
  const last = call(post, opened.bag, person('alice'), {
    query: {},
    body: { id: id, owners: [] }
  });
  const afterLast = store.get(id);
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0253' && last && last.ok === false &&
    last.errors && last.errors[0] === LAST_OWNER &&
    afterLast.ok === true && afterLast.host.owners.length === 1 &&
    afterLast.host.owners[0] === ALICE,
    '3c. removing the last owner is refused',
    JSON.stringify(last));
  const opView = call(get, opened.bag, person('op'), {
    query: { id: id }, body: {}
  });
  const opHtml = draw('/portal/agent-hosts/host', opView, { id: id });
  t.check(opened.bag.status === HttpStatus.OK && opView &&
    opView.role === 'operator' &&
    opHtml.indexOf('name="operators"') < 0 &&
    opHtml.indexOf('name="owners"') < 0 &&
    opHtml.indexOf('name="roles"') < 0 && opHtml.indexOf('<form') < 0 &&
    opHtml.indexOf('name="enabled"') < 0 &&
    opHtml.indexOf('class="owner-remove"') < 0,
    '3d. an operator page changes neither operators, owners nor roles',
    opHtml);
  const ownView = call(get, opened.bag, person('alice'), {
    query: { id: id }, body: {}
  });
  const ownHtml = draw('/portal/agent-hosts/host', ownView, { id: id });
  t.check(opened.bag.status === HttpStatus.OK && ownView &&
    ownView.role === 'owner' &&
    ownHtml.indexOf('name="operators"') >= 0 &&
    ownHtml.indexOf('name="owners"') < 0 &&
    ownHtml.indexOf('name="addOwner"') >= 0 &&
    ownHtml.indexOf('name="enabled"') < 0 &&
    ownHtml.indexOf('name="standing"') < 0 &&
    ownHtml.indexOf('name="policy"') < 0 &&
    ownHtml.indexOf('name="displayName"') < 0 &&
    ownHtml.indexOf('class="owner-remove"') < 0 &&
    ownHtml.indexOf('action="/portal/agent-hosts/host"') >= 0,
    '3e. an owner page edits operators and owners, not policy, ' +
    'and the last owner has no Remove',
    ownHtml);
  const easy = ownHtml;
  t.check(easy.indexOf('<textarea') < 0 &&
    easy.indexOf('<details') < 0 && easy.indexOf('name="roles"') < 0 &&
    easy.split('data-people>').length - 1 === 2 &&
    easy.replace(/<[^>]*>/g, ' ').indexOf('uid=') < 0 &&
    easy.indexOf('class="operator-remove"') >= 0,
    '3e. people are found and removed by name, and nothing is a list to ' +
    'type', easy);
  const kept = (/name="operators" value="([^"]*)"><div data-people>/
    .exec(easy) || [])[1];
  t.equal(kept, OP, '3e. adding an operator keeps the ones there are');
  const widened = store.update(adminCaller(), id, {
    owners: [ALICE, BOB]
  });
  const two = call(get, opened.bag, person('alice'), {
    query: { id: id }, body: {}
  });
  const twoHtml = draw('/portal/agent-hosts/host', two, { id: id });
  t.check(widened.ok === true && two && two.role === 'owner' &&
    twoHtml.indexOf('class="owner-remove"') >= 0,
    '3f. a second owner can be removed from the page',
    twoHtml);
  const policy = call(post, opened.bag, person('alice'), {
    query: {},
    body: { id: id, enabled: true, roles: ['writer'] }
  });
  const afterPolicy = store.get(id);
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0202' && policy && policy.errors &&
    policy.errors[0] === STANDING &&
    afterPolicy.host.roles[0] === 'reader' &&
    afterPolicy.host.displayName === 'Gateway',
    '3g. a security-administrator policy is refused and not applied',
    JSON.stringify(policy));
  const renamed = call(post, opened.bag, person('alice'), {
    query: {},
    body: { id: id, displayName: 'Renamed', roles: ['writer'] }
  });
  const afterName = store.get(id);
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0520' && renamed && renamed.ok === false && renamed.errors &&
    renamed.errors[0] === NOT_PORTAL &&
    afterName.host.displayName === 'Gateway' &&
    afterName.host.roles[0] === 'reader',
    '3h. creating, deleting and renaming are not done from the portal',
    JSON.stringify(renamed));
  const agent = call(post, opened.bag, person(AGENT), {
    query: {},
    body: { id: id, roles: ['writer'] }
  });
  const afterAgent = store.get(id);
  t.check(opened.bag.status === HttpStatus.FORBIDDEN && opened.bag.code ===
    'STS-AGENT-0004' && agent && agent.errors &&
    agent.errors[0] === NOT_ADMIN &&
    afterAgent.host.roles[0] === 'reader',
    '3i. an agent does not administer a host',
    JSON.stringify(agent));
  const mailed = call(post, opened.bag, person('alice'), {
    query: {},
    body: { id: id, email: 'alice@example.com', roles: ['writer'] }
  });
  const afterMail = store.get(id);
  t.check(opened.bag.status === HttpStatus.OK && mailed && mailed.ok === true &&
    mailed.message === 'portalAgents.host.saved for alice-' + STAMP &&
    afterMail.host.roles.length === 1 &&
    afterMail.host.roles[0] === 'writer' &&
    !afterMail.host.email &&
    afterMail.host.displayName === 'Gateway',
    '3j. an email is not authority, and a role name change is',
    JSON.stringify(mailed));
  const row = AUDITED[AUDITED.length - 1] || {};
  t.check(row.action === 'agent.host.updated' &&
    row.actor === 'alice-' + STAMP &&
    row.target === id, '3j. and it is audited', JSON.stringify(row));
  const nobody = call(post, opened.bag, person('alice'), {
    query: {}, body: { id: id, operators: ['nobody'] }
  });
  t.check(opened.bag.status === HttpStatus.BAD_REQUEST && opened.bag.code ===
    'STS-AGENT-0583' && nobody.ok === false &&
    store.get(id).host.operators.join() === OP,
    '3j. a name the directory does not hold is no operator',
    JSON.stringify(nobody));
  const unnamed = call(post, opened.bag,
    { username: '', sub: '', realm: 'default' },
    { query: {}, body: { id: id, roles: ['reader'] } });
  t.check(opened.bag.status === HttpStatus.BAD_REQUEST && opened.bag.code ===
    'STS-AGENT-0203' && unnamed && unnamed.errors &&
    unnamed.errors[0] === NAME_CALLER,
    '3k. a change with no signed-in person is refused',
    JSON.stringify(unnamed));
  const empty = call(get, opened.bag, person('alice'),
    { query: {}, body: {} });
  const emptyHtml = draw('/portal/agent-hosts/host', empty, {});
  t.check(opened.bag.status === HttpStatus.OK && empty && empty.host === null &&
    emptyHtml.indexOf('<form') < 0,
    '3l. a host page with no id draws no form',
    emptyHtml);
  const stranger = call(get, opened.bag, person('carol'), {
    query: { id: id }, body: {}
  });
  t.check(opened.bag.status === HttpStatus.NOT_FOUND && stranger &&
    stranger.ok === false &&
    stranger.errors && stranger.errors[0] === NO_HOST,
    '3m. a person who is neither owner nor operator is told there ' +
    'is no such host',
    JSON.stringify(stranger));
  const grouped = makeHost(store, 'Duty host', [DUTY], []);
  const gina = call(get, opened.bag, person('gina'), {
    query: { id: grouped.host.id }, body: {}
  });
  t.check(grouped.ok === true && opened.bag.status === HttpStatus.OK &&
    gina && gina.role === 'owner' && gina.host &&
    gina.host.id === grouped.host.id,
    '3n. a group DN already on the host makes that member an owner',
    JSON.stringify(gina && gina.role));
  log.debug('Leaving rules().');
}

async function run(t) {
  log.debug('Entering run().');
  people(t);
  t.log.info('=== 1. two lists, twenty a page ===');
  await lists(t);
  t.log.info('=== 2. hosts, twenty a page ===');
  hostList(t);
  t.log.info('=== 3. owners, operators, and what the portal does not do ===');
  // `rules()` uses the shared register of hosts, whose host names an
  // application (#3521) of the register in which every identifier is one.
  const register = hosts.deps.applications;
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  try {
    rules(t);
  } finally {
    hosts.deps.applications = register;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_portal_pages',
  describe: 'Portal approval tasks, notifications and agent hosts ' +
    '(#3028): twenty a page, and an operator or a last owner is refused',
  run: run
};
