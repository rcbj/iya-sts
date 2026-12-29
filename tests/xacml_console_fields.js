// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_console_fields.js
//
// ===========================================================================
// WHAT A TEXT BOX OF PROTOCOLS → XACML NAMES IS SEARCHED FOR (#3028).
//
//   A. The forms of the Policies, the Editor, the Remote PEPs, the PEP
//      clusters, Try a decision and the AuthZEN tab are drawn, and each box
//      a person types in has a search or is in FREE with its reason. FREE has
//      no entry nothing needs, so a new box is noticed.
//   B. What is put in the box is what the operation, or the policy, compares:
//      a username, a client id, an agent's id, a group's name without
//      capitals. The operation is asked with the field's own name.
//   C. A value in a policy is searched for as what it is compared with, and
//      each attribute here is one the policies' vocabulary has.
//   D. A search, a choice and a refusal keep the form they are in, and no
//      other; what is not one of these forms is refused as it always was.
//   E. What a box names is said beside it, by its entry or by its own name.
//   F. A press of the filter's own button is no search, and Enter in the
//      search is one. The route form's own chooser is left alone.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const AgentPeople = require('../admin-ui/web_agent_people');
const Fields = require('../admin-ui/web_xacml_fields');
const Runtime = require('../admin-ui/web_runtime');
const WebAnswers = require('../admin-ui/web_answers');
const WebKit = require('../admin-ui/web_kit');
const HttpStatus = require('../common/http_status');
const templates = require('../xacml/xacml_templates');
const XacmlPage = require('../xacml/web_xacml');
// THE TRANSLATOR A CONTEXT GETS WHEN IT IS GIVEN NONE is English once
// `common/i18n` is loaded, which sets it when it is required, and draws each
// key before. Whether a test file that ran earlier in the same process had
// loaded it decided what these pages read, so the file loads it itself and
// reads English alone or after `agent_console_fields.js`.
require('../common/i18n');

const log = require('bunyan').createLogger({ name: 'xacml_console_fields',
  level: process.env.LOG_LEVEL || 'info' });

const OWN = 'urn:sts:xacml:';
const SUBJECT_ID = 'urn:oasis:names:tc:xacml:1.0:subject:subject-id';
const NEW_NAME = 'a new name';
const PART = 'a part of the policy itself, which names nothing here';
const URL = 'a URL';

// The boxes that have no search, and why.
const FREE = {
  policies: { name: NEW_NAME, alfa: 'the policy itself' },
  editor: { value: 'compared with an attribute of another kind',
            lexical: 'compared with an attribute of another kind',
            attributeId: PART, issuer: PART },
  peps: { csr: 'the request itself' },
  pep: { csr: 'the request itself' },
  cluster: { publicBaseUrl: URL, notifyUrl: URL,
             listeners: 'addresses and ports' },
  decide: { action: 'the action asked about' },
  authzen: { property: PART, attributeId: PART, description: PART,
             callbacks: URL }
};
// The parameters of a template that name nothing of this realm.
const PARAMETER = /^p_/;

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

const writer = Object.assign({}, WebKit.context({}, true),
                             { security: true });

function row(at, kind, node) {
  log.debug('Entering row().');
  log.debug('Leaving row().');
  return { path: at, depth: 0, kind: kind, label: kind, detail: '',
           options: { additions: [], removable: false },
           edit: { node: node, valueShortType: 'string' } };
}

function matchOn(attributeId, value, at) {
  log.debug('Entering matchOn().');
  log.debug('Leaving matchOn().');
  return row(at || 'target.0.0.0', 'match', { matchId: 'equal',
    value: { lexical: value },
    reference: { kind: 'designator', attributeId: attributeId,
                 category: 'c' } });
}

function editor(tree, state) {
  log.debug('Entering editor().');
  log.debug('Leaving editor().');
  return XacmlPage.editorBody(writer, { policies: ['p1'], serviceOwn: [],
    problem: null, tree: tree, problems: [], xpathVersionGaps: [],
    menus: { matchFunctions: [{ value: 'equal', label: 'equal' },
                              { value: 'other', label: 'other' }],
             categories: [], types: [], functions: [] },
    document: '<Policy/>', alfa: '',
    policy: { name: 'p1', enabled: true, isRoot: false, policyId: 'p1',
              kind: 'Policy', version: '1.0', combiningAlgId: '',
              description: '', pepRoute: null } }, state);
}

function authzen(state) {
  log.debug('Entering authzen().');
  log.debug('Leaving authzen().');
  return XacmlPage.authzenBody(writer, { enabled: true, callers: [],
    accessRequests: { rows: [] } }, state);
}

function policies(state) {
  log.debug('Entering policies().');
  log.debug('Leaving policies().');
  return XacmlPage.policiesBody(writer, { policies: [], serviceOwn: [],
    templates: templates.catalogue() }, state);
}

function cluster(state) {
  log.debug('Entering cluster().');
  const one = { name: 'orders', members: [{ pep: 'pep-1', registered: true,
    listeners: {} }] };
  log.debug('Leaving cluster().');
  return XacmlPage.clusterMembers(writer, { cluster: 'orders',
    peps: [{ name: 'pep-3', cluster: null }], state: state }, one);
}

// The boxes a person types in with no search, and the searches whose box is
// not there.
function typedOf(html) {
  log.debug('Entering typedOf().');
  const free = new Set();
  const lost = [];
  const found = [];
  (html.match(/<form\b[\s\S]*?<\/form>/g) || []).forEach(function (form) {
    const boxes = (form.match(/<(?:input|textarea)\b[^>]*>/g) || [])
      .filter((tag) => /^<textarea/.test(tag) || !/ type="/.test(tag) ||
        / type="(?:text|url|email)"/.test(tag))
      .map((tag) => (/ name="([^"]*)"/.exec(tag) || ['', ''])[1]);
    const tokens = (form.match(/ name="fgfind\.[^"]*"/g) || []).map((name) =>
      name.slice(' name="fgfind.'.length, -1));
    const names = tokens.map((token) => AgentPeople.nameOf(token));
    found.push(...tokens);
    boxes.filter((name) => names.indexOf(name) < 0)
      .forEach((name) => free.add(name));
    lost.push(...names.filter((name) => boxes.indexOf(name) < 0));
    // Enter in a box is the form's own button, never a Find.
    if (tokens.length && !/ class="default-submit"/.test(
      (/<button type="submit"[^>]*>/.exec(form) || [''])[0])) {
      lost.push('default button: ' + tokens[0]);
    }
  });
  log.debug('Leaving typedOf(). ' + free.size);
  return { free: Array.from(free).sort(), lost: lost, tokens: found };
}

function everyBox(t) {
  log.debug('Entering everyBox().');
  const pep = { name: 'pep-1', kind: 'embedded', identityAccount: {
    username: 'pep-1' } };
  const pages = {
    policies: policies(),
    editor: editor([matchOn(OWN + 'role', 'reader', 'target.0'),
      matchOn('urn:other', 'x', 'target.1'),
      row('condition.args.0', 'expression', { kind: 'value',
        lexical: 'x', type: 's' })]),
    peps: XacmlPage.credentialForm(writer.t, '', 'new'),
    pep: XacmlPage.credentialForm(writer.t, pep.name, 'pep') +
      XacmlPage.bindingForm(writer.t, pep.name, 'orders'),
    cluster: cluster(),
    decide: XacmlPage.decideBody(writer, {}),
    authzen: authzen()
  };
  const tokens = {};
  Object.keys(pages).forEach(function (page) {
    const said = typedOf(pages[page]);
    tokens[page] = said.tokens;
    const free = said.free.filter((name) => !PARAMETER.test(name) &&
      !/^field\./.test(name));
    same(t, free, Object.keys(FREE[page]).sort(),
         'A. ' + page + ': each box is searched for, or has its reason here');
    same(t, said.lost, [], 'A. ' + page + ': each search fills a box of its ' +
         'form, which Enter still sends');
  });
  same(t, tokens.policies.sort(), ['xApplications.role-issuance.deviceExempt',
    'xApplications.role-issuance.neverLockOut',
    'xApplications.role-issuance.requireHardwareProtected',
    'xApplications.role-issuance.requirePhishingResistant',
    'xApplications.transaction-token-issuance.clients',
    'xOne.abac.resource', 'xOne.fga-default.application',
    'xOne.mcp-server.application',
    'xOperations.agent-authorization.deniedOperations',
    'xOwner.uma-owner-default.owner',
    'xRoles.rbac.adminRoles', 'xRoles.rbac.readerRoles'],
  'A. the parameters of the templates that name something');
  same(t, [tokens.authzen, tokens.decide, tokens.peps, tokens.pep,
           tokens.cluster],
       [['xCaller.scope', 'xScope', 'xCaller.callbacks'],
        ['xSubject', 'xResource'], ['xPepName', 'xBound.credential'],
        ['xBound.credential', 'xBound.binding'], ['xMember']],
       'A. and the fields of the other tabs');
  const twice = [].concat(...['policies', 'peps', 'decide', 'authzen']
    .map((page) => (pages[page].match(/ id="fg[cvq]-[^"]*"/g) || [])))
    .filter((id, i, all) => all.indexOf(id) !== i);
  same(t, twice, [], 'A. no two fields of the page have one id');
  const reader = Object.assign({}, WebKit.context({}, false));
  same(t, typedOf(XacmlPage.authzenBody(reader, {})).tokens, [],
       'A. who may not write is drawn no search');
  log.debug('Leaving everyBox().');
}

const LISTS = {
  users: [{ key: 'ann', name: 'Ann Ames', dn: 'uid=ann, OU=Users,dc=x' }],
  groups: [{ cn: 'Payers', dn: 'cn=Payers, ou=groups,dc=x' }],
  applications: [{ identifier: 'client-1', name: 'Orders',
                   dn: 'cn=client-1,ou=applications,dc=x' }],
  agents: [{ id: 'urn:uuid:1', displayName: 'Clerk' }],
  devices: [{ id: 'dev-1', label: 'Laptop' }],
  shownRoles: [{ name: 'readers', description: 'They read' }]
};

function runtimeOf(answers, more) {
  log.debug('Entering runtimeOf().');
  const rt = Object.assign(Object.create(Runtime.prototype), {
    names: new Map(), prefix: '', asked: [],
    view: { json: {} }, t: WebKit.context().t,
    env: { document: { getElementById: () => null } },
    drawView: () => undefined,
    apiJson: function (method, asked) {
      rt.asked.push(asked);
      return Promise.resolve(answers ? { status: HttpStatus.OK,
                                         json: answers } : null);
    } }, more);
  log.debug('Leaving runtimeOf().');
  return rt;
}

async function values(t) {
  log.debug('Entering values().');
  const find = async function (token, which) {
    log.debug('Entering find(). ' + token);
    const rt = runtimeOf(LISTS);
    await rt.agentPeopleSearch({ fgsearch: token,
      ['fgfind.' + token]: 'a', ['fgkind.' + token]: which || '' });
    const found = rt.view.json.state.finds[token];
    log.debug('Leaving find().');
    return [rt.asked[0].split('?')[0].replace('/admin-api/', ''),
            found.rows.map((one) => one.value).join(' '), found.which];
  };
  same(t, [await find('xSubject'), await find('xSubject', 'applications'),
           await find('xSubject', 'agents'),
           await find('xMatch-subject.a.b', 'agents')],
       [['users', 'ann', 'people'],
        ['applications', 'client-1', 'applications'],
        ['agents', 'urn:uuid:1', 'agents'],
        ['agents', 'urn:uuid:1', 'agents']],
       'B. a decision is asked about a username, a client id or an agent id');
  same(t, [await find('xMatch-owner.p'), await find('xMatch-owner.p',
                                                    'groups'),
           await find('xMatch-groupkey.p'), await find('xMatch-group.p')],
       [['users', 'uid=ann,ou=users,dc=x', 'people'],
        ['groups', 'cn=payers,ou=groups,dc=x', 'groups'],
        ['groups', 'cn=payers,ou=groups,dc=x', ''],
        ['groups', 'cn=Payers, ou=groups,dc=x', '']],
       'B. an owner and a group as the policies compare them');
  same(t, [await find('xCaller.scope'), await find('xPepName'),
           await find('xValue-device.p'), await find('xValue-role.p'),
           await find('xScope')],
       [['users', 'uid=ann, OU=Users,dc=x', 'people'], ['users', 'ann', ''],
        ['devices', 'dev-1', ''], ['roles', 'readers', ''],
        ['applications', 'client-1', '']],
       'B. a caller by the entry, and the rest by their own names');
  const lost = runtimeOf(null);
  await lost.agentPeopleSearch({ fgsearch: 'xSubject' });
  same(t, lost.view.json.state.finds.xSubject.failed, true,
       'B. a list that could not be read is no empty one');
  same(t, [AgentPeople.nameOf('xRoles.rbac.adminRoles'),
           AgentPeople.nameOf('xMatch-role.a.b'),
           AgentPeople.nameOf('xValue-role.a.b'),
           AgentPeople.nameOf('xMember')],
       ['p_adminRoles', 'value', 'lexical', 'pep'],
       'B. and each is posted under the name the operation has');
  log.debug('Leaving values().');
}

function attributes(t) {
  log.debug('Entering attributes().');
  const of = (id) => Fields.ofAttribute('xMatch', id, 'p');
  same(t, [of(SUBJECT_ID), of(OWN + 'role'), of('memberOf'),
           of('urn:sts:xacml:attribute:memberOf'),
           of(OWN + 'exchange:subject-group'), of(OWN + 'agent:host')],
       ['xMatch-subject.p', 'xMatch-role.p', 'xMatch-group.p',
        'xMatch-group.p', 'xMatch-groupkey.p', 'xMatch-host.p'],
       'C. a value is searched for as what its attribute holds');
  same(t, [of(OWN + 'uma:owner'), of(OWN + 'agent:owner'),
           of(OWN + 'agent:sponsor')],
       ['xMatch-subjectid.p', 'xMatch-party.p', 'xMatch-person.p'],
       'C. a resource\'s owner by the subject, and an agent\'s by the entry');
  same(t, ['', undefined, 'constructor', OWN + 'scope', 'employeeType']
    .map(of), ['', '', '', '', ''],
       'C. and one whose attribute holds no such thing is a text box');
  // Every name of the table is in the sources that make the vocabulary.
  const dir = path.join(__dirname, '..', 'xacml');
  const source = fs.readdirSync(dir).filter((name) => /\.(js|ts)$/.test(name))
    .map((name) => fs.readFileSync(path.join(dir, name), 'utf8')).join('\n');
  const table = fs.readFileSync(path.join(__dirname, '..', 'admin-ui',
                                          'web_xacml_fields.js'), 'utf8');
  const names = (table.match(/\[OWN \+ '([^']+)'\]/g) || []).map((one) =>
    OWN + /'([^']+)'/.exec(one)[1]);
  t.check(names.length > 20, 'C. the table was read', String(names.length));
  same(t, names.filter((name) => source.indexOf('\'' + name + '\'') < 0 &&
    source.indexOf('"' + name + '"') < 0), [],
  'C. every attribute of it is one the policies have');

  const designator = (at, id) => row(at, 'expression',
    { kind: 'designator', attributeId: id });
  const value = (at) => row(at, 'expression', { kind: 'value', lexical: 'v',
                                                type: 's' });
  const tree = [value('c.args.0.args.0'), designator('c.args.0.args.1',
                                                     OWN + 'role'),
    value('c.args.1.args.0.args.0'), designator('c.args.1.args.1',
                                                SUBJECT_ID),
    value('c.args.2.args.0'), designator('c.args.2.args.1', OWN + 'role'),
    designator('c.args.2.args.2', SUBJECT_ID), value('d')];
  same(t, ['c.args.0.args.0', 'c.args.1.args.0.args.0', 'c.args.2.args.0',
           'd'].map((at) => Fields.ofExpression(tree, at).token),
       ['xValue-role.c.args.0.args.0',
        'xValue-subject.c.args.1.args.0.args.0', '', ''],
       'C. in an expression, by the one attribute beside it, or beside its ' +
       'list; between two it is a text box');
  const html = editor(tree);
  same(t, [html.indexOf('id="fgc-xValue-role.c.args.0.args.0"') > 0,
           typedOf(html).tokens.length], [true, 2],
       'C. and the editor draws those');
  log.debug('Leaving attributes().');
}

function boxes(html, name) {
  log.debug('Entering boxes().');
  log.debug('Leaving boxes().');
  return (html.match(new RegExp('<input type="text" name="' + name +
    '"[^>]*>', 'g')) || []).map((tag) =>
    WebKit.unescapeText((/ value="([^"]*)"/.exec(tag) || ['', ''])[1]))
    .filter(Boolean);
}

async function drafts(t) {
  log.debug('Entering drafts().');
  const press = async function (fields, state) {
    log.debug('Entering press().');
    const rt = runtimeOf(LISTS);
    rt.view.json = { state: state };
    await rt.agentPeopleSearch(fields);
    log.debug('Leaving press().');
    return rt.view.json.state;
  };
  const rbac = { action: 'create-from-template', template: 'rbac',
                 name: 'mine', p_adminRoles: 'one, two', p_readerRoles: 'r' };
  const made = function (fields) {
    log.debug('Entering made().');
    Fields.foldRoles(fields);
    const answers = {};
    Object.keys(fields).filter((name) => /^p_/.test(name))
      .forEach((name) => {
        answers[name.slice(2)] = fields[name];
      });
    const policy = templates.build('rbac', answers, { name: 'x' }).policy;
    log.debug('Leaving made().');
    return [fields.xroles === undefined].concat(policy.rules.map((rule) => {
      const match = rule.target.anyOf[0].allOf[0].matches[0];
      return match.reference.attributeId + '=' + match.value.lexical;
    }));
  };
  const chosen = (html) => (html.match(
    /name="xroles" value="[a-z]*" checked/g) || []).join(' ');
  const fresh = policies(undefined);
  same(t, [chosen(fresh), boxes(fresh, 'p_adminRoles'),
           boxes(fresh, 'p_roleAttribute')],
       ['name="xroles" value="realm" checked', [], ['employeeType']],
       'D. a new role-based policy compares the roles of the realm');
  same(t, [made({ xroles: 'realm', p_roleAttribute: 'employeeType',
                  p_adminRoles: 'readers', p_readerRoles: '' }),
           made({ xroles: 'attribute', p_roleAttribute: 'employeeType',
                  p_adminRoles: 'admin', p_readerRoles: '' }),
           made({ p_adminRoles: 'x' })],
       [[true, OWN + 'role=readers'], [true, 'employeeType=admin'],
        [true, 'employeeType=x', 'employeeType=staff']],
       'D. the attribute is what was chosen, no role is added that nobody ' +
       'chose, and an API caller\'s answers are what they were');
  const other = policies({ drafts: { ['create-from-template.rbac']: {
    template: 'rbac', p_roleAttribute: 'title', p_adminRoles: 'chief' } } });
  same(t, [chosen(other), boxes(other, 'p_roleAttribute'),
           boxes(other, 'p_adminRoles')],
       ['name="xroles" value="attribute" checked', ['title'], ['chief']],
       'D. and another attribute is kept, with its values');
  let state = await press(Object.assign({ fgadd: 'xRoles.rbac.adminRoles|' +
    'readers' }, rbac));
  let html = policies(state);
  same(t, [boxes(html, 'p_adminRoles'), boxes(html, 'p_readerRoles'),
           boxes(html, 'name').indexOf('mine') >= 0,
           (html.match(/<details open>/g) || []).length],
       [['one, two, readers'], ['r'], true, 1],
       'D. a role is added to the list, in the one template that is open');
  state = await press({ action: 'set-scope', caller: 'ann',
    applications: ['a b', ''], fgadd: 'xScope|client-1' }, state);
  html = authzen(state);
  same(t, [boxes(html, 'caller'), boxes(html, 'applications'),
           boxes(policies(state), 'p_readerRoles')],
       [['ann'], ['a b', 'client-1'], ['r']],
       'D. an application gets a box of its own, the callbacks\' caller ' +
       'stays empty, and the other forms keep theirs');
  state = await press({ subject: 'ann', action: 'read', resource: 'x',
                        fgadd: 'xResource|client-1' });
  html = XacmlPage.decideBody(writer, { subject: 'old', state: null }, state);
  same(t, [boxes(html, 'subject'), boxes(html, 'action'),
           boxes(html, 'resource')], [['ann'], ['read'], ['client-1']],
       'D. a decision\'s question keeps the rest');

  const tree = [matchOn(OWN + 'role', 'one', 'target.0'),
                matchOn(OWN + 'role', 'two', 'target.1')];
  state = await press({ action: 'edit-match', path: 'target.1',
    matchId: 'other', value: 'x', fgadd: 'xMatch-role.target.1|readers' });
  html = editor(tree, state);
  same(t, [boxes(html, 'value'),
           (html.match(/value="other" selected/g) || []).length],
       [['one', 'readers'], 1], 'D. a node\'s value in that node alone');

  const refuse = (page, fields) => WebAnswers.redraw(page, fields.action,
    fields, { ok: false, errors: ['No such <role>.'] },
    { state: { finds: { xScope: {} } } }, writer.t);
  let again = refuse('/admin/xacml', { action: 'edit-match', path: 'target.0',
    matchId: 'other', value: 'typed' });
  same(t, [boxes(editor(tree, again.json.state), 'value'),
           again.json.state.finds,
           again.banner.indexOf('No such &lt;role&gt;.') > 0],
       [['typed', 'two'], {}, true],
       'D. a refused edit keeps what was typed, under the refusal');
  again = refuse('/admin/xacml', rbac);
  const kept = boxes(policies(again.json.state), 'p_adminRoles');
  again = refuse('/admin/xacml/peps', { action: 'issue-pep-credential',
    name: 'pep-9', csr: '<csr>', application: 'client-1',
    revokePrevious: 'true' });
  html = XacmlPage.credentialForm(writer.t, '', 'new', again.json.state);
  const bound = refuse('/admin/xacml/peps', { action: 'set-pep-application',
    name: 'pep-1', application: 'none' });
  const joined = refuse('/admin/xacml/peps', { cluster: 'orders',
    action: 'add-pep-cluster-member', pep: 'pep-9', publicBaseUrl: 'u' });
  same(t, [kept, boxes(html, 'name'), boxes(html, 'application'),
           html.indexOf('&lt;csr&gt;</textarea>') > 0,
           /value="true" checked/.test(html),
           boxes(XacmlPage.bindingForm(writer.t, 'pep-1', 'orders',
                                       bound.json.state), 'application'),
           boxes(cluster(joined.json.state), 'pep')],
       [['one, two'], ['pep-9'], ['client-1'], true, true, ['none'],
        ['pep-9']], 'D. and so do the other forms');
  same(t, [refuse('/admin/xacml', { action: 'edit-match', path: 'target.0',
                                    attributeId: 'x' }),
           refuse('/admin/xacml', { action: 'delete', name: 'p' }),
           refuse('/admin/agents', rbac)], [null, null, null],
       'D. a form that is none of these is refused as it was');
  same(t, WebAnswers.redraw('/admin/xacml', rbac.action, rbac, { ok: true },
                            {}, writer.t), null,
       'D. and one that was taken is not kept');
  log.debug('Leaving drafts().');
}

function idBox(token, value) {
  log.debug('Entering idBox().');
  const line = { textContent: '', className: '',
                 classList: { contains: (name) => name === 'fg-named' } };
  log.debug('Leaving idBox().');
  return { value: value, nextElementSibling: line, line: line,
    getAttribute: (name) => (name === 'data-named' ? token : null) };
}

async function names(t) {
  log.debug('Entering names().');
  const said = async function (token, value, answers) {
    log.debug('Entering said(). ' + token);
    const rt = runtimeOf(answers === undefined ? LISTS : answers);
    const box = idBox(token, value);
    await rt.nameFields({ querySelectorAll: () => [box] });
    await rt.nameFields({ querySelectorAll: () => [box] });
    log.debug('Leaving said().');
    return [box.line.textContent, rt.asked.length];
  };
  const NONE = 'Nothing in this realm has this id.';
  same(t, [await said('xCaller.scope', 'uid=ann,ou=users,dc=x'),
           await said('xCaller.scope', 'ann'),
           await said('xCaller.scope', 'cn=client-1,ou=applications,dc=x'),
           await said('xMatch-groupkey.p', 'cn=payers,ou=groups,dc=x'),
           await said('xMatch-owner.p', 'cn=payers,ou=groups,dc=x')],
       [['Ann Ames', 1], ['Ann Ames', 1], ['Orders', 1], ['Payers', 1],
        ['Payers', 1]],
       'E. an entry is named by one question, whatever its capitals');
  same(t, [await said('xSubject', 'client-1'),
           await said('xSubject', 'urn:uuid:1'),
           await said('xValue-device.p', 'dev-1')],
       [['Orders', 2], ['Clerk', 1], ['Laptop', 1]],
       'E. a username, a client id and an agent\'s id too');
  same(t, [await said('xSubject', 'nobody'),
           await said('xCaller.scope', 'uid=gone,ou=users,dc=x'),
           (await said('xSubject', 'ann', null))[0],
           (await said('xSubject', 'gone', { users: [], applications: [],
                                             pages: 3 }))[0]],
       [[NONE, 2], [NONE, 1], 'Its name could not be looked up.',
        'Its name could not be looked up.'],
       'E. what is not here is said, and a failure is not that');
  same(t, Fields.lookups('cn=a\\,b,ou=groups,dc=x', ['groups'])[0].path,
       '/admin-api/groups?q=a%2Cb&per=100',
       'E. a name with a comma is asked for whole');
  log.debug('Leaving names().');
}

function presses(t) {
  log.debug('Entering presses().');
  const form = {};
  const rt = (box) => runtimeOf(LISTS, { env: { document: {
    activeElement: box } } });
  const find = { form: form, getAttribute: () => 'xSubject' };
  const plain = { form: form, getAttribute: () => null };
  const own = { name: '', className: '' };
  same(t, [rt(plain).searchPressed(form, '/admin/xacml', own),
           rt(plain).searchPressed(form, '/admin/xacml',
                                   { name: 'fgsearch', className: '' }),
           rt(find).searchPressed(form, '/admin/xacml',
                                  { name: '', className: 'default-submit' }),
           rt(plain).searchPressed(form, '/admin/audit',
                                   { name: 'fgsearch', className: '' })],
       [false, true, true, false],
       'F. a Find or Enter in the search is one, and the filter\'s own ' +
       'button is not');
  const is = (page, fields) => [WebAnswers.isFieldSearch(page, fields),
                                WebAnswers.isXacmlSearch(page, fields)];
  same(t, [is('/admin/xacml/decide', { fgsearch: 'xSubject' }),
           is('/admin/xacml/peps', { fgadd: 'xBound.binding|client-1' }),
           is('/admin/xacml/peps', { fgsearch: 'application' }),
           is('/admin/xacml', { fgsearch: 'other' }),
           is('/admin/xacml', { action: 'set-scope' }),
           is('/admin/users', { fgsearch: 'xSubject' })],
       [[true, true], [true, true], [true, false], [false, false],
        [false, false], [false, false]],
       'F. and each goes where it is answered');
  log.debug('Leaving presses().');
}

async function run(t) {
  log.debug('Entering run().');
  everyBox(t);
  await values(t);
  attributes(t);
  await drafts(t);
  await names(t);
  presses(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'xacml_console_fields',
  describe: 'every box of the console\'s XACML page that names something is ' +
            'searched for, or has its reason here (#3028)',
  run: run
};
