// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: console_live_fields.js
//
// ===========================================================================
// A FIELD THAT NAMES SOMETHING, SEARCHED WHERE IT STANDS (#3028): the
// settings that name a group, a role or a policy, the person of a claims
// preview, and the forms of Shared Signals. Beside them, what a policy
// compares with a subject.
//
//   A. Each is drawn with a search of its own, no two with one id, and each
//      setting of the table is one the service has.
//   B. What a choice puts in the box is what is compared: a group's name in a
//      list, a role's, a policy's, a username, a subject identifier.
//   C. A search and a choice change the cell alone. A page that was drawn
//      again meanwhile is left as it is.
//   D. A person is stored by their subject, asked for when they are chosen;
//      where that fails the field keeps what it had, and says so.
//   E. A stored subject has the person's name beside it, and one that is
//      nobody's is said to be.
//   F. What was typed in a search is sent with no form.
// ===========================================================================

const AgentPeople = require('../admin-ui/web_agent_people');
const CaepRiscPage = require('../ssf/web_caep_risc');
const ClaimsPage = require('../admin-ui/web_claims');
const Fields = require('../admin-ui/web_xacml_fields');
const HttpStatus = require('../common/http_status');
const Runtime = require('../admin-ui/web_runtime');
const SettingsForms = require('../admin-ui/web_settings');
const SsfPage = require('../ssf/web_ssf');
const WebAnswers = require('../admin-ui/web_answers');
const WebKit = require('../admin-ui/web_kit');
const config = require('../common/config');
// THE TRANSLATOR A CONTEXT GETS WHEN IT IS GIVEN NONE is English once
// `common/i18n` is loaded, which sets it when it is required, and draws each
// key before. Whether a test file that ran earlier in the same process had
// loaded it decided what these pages read, so the file loads it itself and
// reads English alone or after `agent_console_fields.js`.
require('../common/i18n');

const log = require('bunyan').createLogger({ name: 'console_live_fields',
  level: process.env.LOG_LEVEL || 'info' });

const SETTINGS = ['delegation.protectedGroups', 'delegation.actorRole',
  'xacml.accessPolicy', 'xacml.issuancePolicy', 'xacml.riskResponsePolicy',
  'xacml.signalResponsePolicy',
  // A group by its name (#3524).
  'roles.agentSupervisorGroup', 'roles.remotePepGroup',
  'roles.xacmlUserGroup', 'roles.authzenPepGroup',
  'roles.pivKeyRecoveryGroup', 'admin.readGroup', 'admin.writeGroup',
  'admin.securityGroup', 'selfService.defaultGroups',
  'pki.sshGroupPrincipals', 'selfService.defaultRoles',
  'agents.accountablePerson', 'agents.registrationSponsor',
  'oid4vci.offerUsername'];
const SUBJECT = 'urn:uuid:11111111-2222-4333-8444-555555555555';
// What a name that is nobody's is said to be.
const NONE = 'Nothing in this realm has this id.';
const writer = Object.assign({}, WebKit.context({}, true),
                             { security: true });
const T = writer.t;

function same(t, got, want, what) {
  log.debug('Entering same().');
  t.equal(JSON.stringify(got), JSON.stringify(want), what);
  log.debug('Leaving same().');
}

function setting(key, text) {
  log.debug('Entering setting(). ' + key);
  log.debug('Leaving setting().');
  return { key: key, type: 'string', text: text || '', description: 'What it ' +
    'does.', editable: true, source: 'default', tags: [] };
}

function pages() {
  log.debug('Entering pages().');
  const stream = (id) => ({ stream_id: id, status: 'enabled',
    iss: 'https://sts.example/ssf', subjects: [], queue: [], log: [],
    events_requested: [], events_delivered: [], events_supported: [],
    delivery: {}, deadLetters: [], counters: {}, aud: [] });
  log.debug('Leaving pages().');
  return {
    claims: ClaimsPage.claimPreviewForm('/admin/claims', 'ann',
                                        { entryFound: true }, T),
    risc: CaepRiscPage.riscBody(writer, { installed: true, enabled: true,
      accounts: [], catalogue: [], settings: { groups: [] } }, []),
    streams: SsfPage.ssfStreamCard(stream('one'), {}, T) +
      SsfPage.ssfStreamCard(stream('two'), {}, T),
    settings: SETTINGS.map((key) =>
      SettingsForms.row(setting(key), '/admin/config', {}, T)).join('')
  };
}

function drawn(t) {
  log.debug('Entering drawn().');
  const html = pages();
  const tokens = (page) => (html[page].match(/ name="fgfind\.[^"]*"/g) || [])
    .map((one) => one.slice(' name="fgfind.'.length, -1));
  same(t, [tokens('claims'), tokens('risc'), tokens('streams')],
       [['lUser'], ['lAccount'], ['lSubject.one', 'lSubject.two']],
       'A. a preview, an account and each stream\'s subject have a search');
  same(t, tokens('settings').map(AgentPeople.nameOf), SETTINGS,
       'A. and so has each setting that names something');
  same(t, SETTINGS.filter((key) => !config.SETTINGS.some((row) =>
    row.key === key)), [], 'A. which the service has');
  Object.keys(html).forEach(function (page) {
    const ids = (html[page].match(/ id="[^"]*"/g) || []);
    same(t, ids.filter((id, i) => ids.indexOf(id) !== i), [],
         'A. ' + page + ': no two things have one id');
  });
  t.check(html.settings.indexOf('id="cfg-delegation-actorRole"') > 0,
          'A. a setting\'s box keeps its id');
  t.check(/name="reason_admin"/.test(html.risc) &&
    /name="reason_user"/.test(html.risc) &&
    (html.risc.match(/<select data-reason/g) || []).length === 2 &&
    (html.streams.match(/<select data-reason/g) || []).length === 2,
  'A. and the reasons of Shared Signals are chosen from a list');
  same(t, [Fields.ofSetting('xacml.accessPolicy'), Fields.ofSetting('other'),
           Fields.ofSetting('constructor')], ['sAccess', '', ''],
       'A. another setting has none');
  log.debug('Leaving drawn().');
}

// A cell as the runtime uses it, and everything it touched.
function cellOf(token, value, issuer) {
  log.debug('Entering cellOf(). ' + token);
  const seen = { find: '', open: false, focused: '', connected: true };
  const box = { value: value, nextElementSibling: null,
    getAttribute: () => null, focus: () => {
      seen.focused = 'box';
    } };
  const old = { set outerHTML(html) {
    seen.find = html;
  } };
  const cell = {
    get isConnected() {
      return seen.connected;
    },
    getAttribute: (name) => (name === 'data-issuer' ? issuer || null
      : 'Field'),
    querySelector: (css) => (css === '.fg-find' ? old
      : css === 'input[data-fg-find]' ? { focus: () => {
        seen.focused = 'search';
      } } : box),
    classList: { toggle: (name, on) => {
      seen.open = on;
    } } };
  log.debug('Leaving cellOf().');
  return { cell: cell, box: box, seen: seen };
}

function runtimeOf(answer) {
  log.debug('Entering runtimeOf().');
  const rt = Object.assign(Object.create(Runtime.prototype), {
    names: new Map(), prefix: '', asked: [], drawn: 0, dirty: false, t: T,
    view: { json: {} },
    env: { document: { getElementById: () => null,
                       querySelectorAll: () => [] } },
    drawView: () => {
      rt.drawn += 1;
    },
    markSettings: () => undefined,
    apiJson: (method, asked) => {
      rt.asked.push(asked);
      return Promise.resolve(answer(asked));
    } });
  log.debug('Leaving runtimeOf().');
  return rt;
}

const LISTS = {
  users: [{ key: 'ann', name: 'Ann Ames', dn: 'uid=ann,ou=users,dc=x' },
          { key: 'ghost', name: 'No entry', dn: '' }],
  groups: [{ cn: 'Payers', dn: 'cn=Payers,ou=groups,dc=x' },
           { cn: 'a, b', dn: 'cn=a\\, b,ou=groups,dc=x' }],
  applications: [{ identifier: 'client-1', name: 'Orders',
                   dn: 'cn=client-1,ou=applications,dc=x' }],
  shownRoles: [{ name: 'readers', description: 'They read' }],
  policies: [{ name: 'own-policy', description: 'Ours' }]
};
const PERSON = { known: true, subject: SUBJECT, user: { key: SUBJECT },
  ldap: { entry: { attributes: { uid: ['ann'] } } } };
const lists = (asked) => ({ status: HttpStatus.OK,
  json: /[?&]user=/.test(asked) ? PERSON : LISTS });

async function pressed(rt, at, token, more) {
  log.debug('Entering pressed(). ' + token);
  await rt.searchInPlace(at.cell, Object.assign({
    [AgentPeople.nameOf(token)]: at.box.value,
    ['fgfind.' + token]: 'a' }, more), '/admin/config');
  log.debug('Leaving pressed().');
}

async function values(t) {
  log.debug('Entering values().');
  const offered = async function (token, which) {
    log.debug('Entering offered(). ' + token);
    const at = cellOf(token, '');
    await pressed(runtimeOf(lists), at, token, { fgsearch: token,
      ['fgkind.' + token]: which || '' });
    log.debug('Leaving offered().');
    return (at.seen.find.match(/ name="fgadd"[^>]* value="[^"]*"/g) || [])
      .map((one) => WebKit.unescapeText(/ value="([^"]*)"/.exec(one)[1]
        .split('|')[1])).join(' ');
  };
  same(t, [await offered('sProtected'), await offered('sActorRole'),
           await offered('sAccess'), await offered('sSignal'),
           await offered('lUser'), await offered('lSubject.one'),
           await offered('sSshPrincipals'), await offered('sDefaultRoles'),
           await offered('sSponsor'), await offered('eRotate.entry.2.key')],
       ['Payers', 'readers', 'own-policy', 'own-policy', 'ann ghost', 'ann',
        'Payers', 'readers', 'ann ghost', 'client-1'],
       'B. each field is offered what it is compared with');
  const at = cellOf('sProtected', 'typed');
  const rt = runtimeOf(lists);
  await pressed(rt, at, 'sProtected', { fgadd: 'sProtected|Payers' });
  same(t, at.box.value, 'typed, Payers',
       'B. a group is added to the list in the box');
  await pressed(rt, at, 'sProtected', { fgadd: 'sProtected|payers' });
  same(t, at.box.value.match(/payers/gi).length, 1, 'B. once');
  const pair = cellOf('eRotate.entry.2.key', 'typed');
  await pressed(rt, pair, 'eRotate.entry.2.key',
                { fgadd: 'eRotate.entry.2.key|client-1' });
  same(t, [pair.box.value, AgentPeople.nameOf('eRotate.entry.2.key'),
           Fields.ofEntryKey('oauth2.clientSecretAutoRotate', 2),
           Fields.ofEntryKey('risk.signalFactors', 1)],
       ['client-1', 'oauth2.clientSecretAutoRotate.entry.2.key',
        'eRotate.entry.2.key', ''],
       'B. a pair\'s key is the client chosen, in that line\'s box alone');
  log.debug('Leaving values().');
}

async function inPlace(t) {
  log.debug('Entering inPlace().');
  const rt = runtimeOf(lists);
  const at = cellOf('sActorRole', 'typed');
  await pressed(rt, at, 'sActorRole', { fgsearch: 'sActorRole' });
  same(t, [at.box.value, at.seen.open, at.seen.focused, rt.drawn, rt.dirty,
           rt.view.json],
       ['typed', true, 'search', 0, false, {}],
       'C. a search changes no value, and the page is not drawn again');
  await pressed(rt, at, 'sActorRole', { fgadd: 'sActorRole|readers' });
  same(t, [at.box.value, at.seen.open, at.seen.focused, rt.drawn, rt.dirty],
       ['readers', false, 'box', 0, true],
       'C. a choice is in the box, not saved, with the keyboard in it');
  const gone = cellOf('sActorRole', 'typed');
  gone.seen.connected = false;
  await pressed(rt, gone, 'sActorRole', { fgadd: 'sActorRole|readers' });
  same(t, [gone.box.value, gone.seen.find], ['typed', ''],
       'C. a page drawn again meanwhile is left as it is');
  const form = {};
  const box = { form: form, closest: () => at.cell,
                getAttribute: () => 'sActorRole' };
  rt.env.document.activeElement = box;
  same(t, [rt.searchPressed(form, '/admin/config', { name: '',
    className: 'default-submit', closest: () => null }),
  rt.searchPressed(form, '/admin/config', { name: '', className: '',
                                            closest: () => null })],
  [true, false], 'C. Enter in the search is one, and Save is not');
  log.debug('Leaving inPlace().');
}

async function subjects(t) {
  log.debug('Entering subjects().');
  const rt = runtimeOf(lists);
  const token = 'lSubject.one';
  const at = cellOf(token, '', 'https://sts.example/ssf');
  await pressed(rt, at, token, { fgadd: token + '|ann' });
  same(t, [JSON.parse(at.box.value), rt.asked[0]],
       [{ format: 'iss_sub', iss: 'https://sts.example/ssf', sub: SUBJECT },
        '/admin-api/users?user=ann'],
       'D. an event\'s subject is the stream\'s issuer and the person\'s ' +
       'subject');
  const owner = 'xMatch-subjectid.target.0';
  const policy = async function (which, value) {
    log.debug('Entering policy(). ' + which);
    const one = runtimeOf(lists);
    await one.agentPeopleSearch({ fgadd: owner + '|' + value, value: 'old',
      action: 'edit-match', path: 'target.0', ['fgkind.' + owner]: which });
    log.debug('Leaving policy().');
    return JSON.stringify(one.view.json.state);
  };
  t.check((await policy('people', 'ann')).indexOf(SUBJECT) > 0,
          'D. a resource\'s owner in a policy is the subject');
  const application = await policy('applications', 'client-1');
  t.check(application.indexOf('client-1') > 0 &&
    application.indexOf(SUBJECT) < 0,
  'D. and an application its own identifier');
  for (const broken of [() => null, () => ({ status: HttpStatus.OK,
    json: { known: false } })]) {
    const lost = cellOf(token, 'typed', 'https://sts.example/ssf');
    await pressed(runtimeOf(broken), lost, token, { fgadd: token + '|ann' });
    same(t, [lost.box.value, lost.seen.open], ['typed', true],
         'D. a subject that could not be had leaves the field as it was');
    t.check(lost.seen.find.length > 0, 'D. and the search says so');
  }
  log.debug('Leaving subjects().');
}

async function names(t) {
  log.debug('Entering names().');
  const said = async function (token, value, answer) {
    log.debug('Entering said(). ' + token);
    const line = { textContent: '', className: '',
                   classList: { contains: (name) => name === 'fg-named' } };
    const box = { value: value, nextElementSibling: line,
      getAttribute: (name) => (name === 'data-named' ? token : null) };
    const rt = runtimeOf(answer);
    await rt.nameFields({ querySelectorAll: () => [box] });
    log.debug('Leaving said().');
    return line.textContent;
  };
  const event = JSON.stringify({ format: 'iss_sub', iss: 'i', sub: SUBJECT });
  const nobody = () => ({ status: HttpStatus.OK, json: { known: false } });
  same(t, [await said('lSubject.one', event, lists),
           await said('xMatch-subjectid.p', SUBJECT, lists),
           await said('xMatch-subjectid.p', SUBJECT, nobody),
           await said('xMatch-subjectid.p', 'client-1', lists),
           await said('lUser', 'ann', lists)],
       ['ann', 'ann', NONE, 'Orders', 'Ann Ames'],
       'E. a subject has a name beside it, or is said to be nobody\'s');
  same(t, [await said('lSubject.one', '{"format":', lists)].map((one) =>
    one === 'ann'), [false], 'E. and a text that is not finished names no one');
  same(t, [await said('sAccountable', 'ann', lists),
           await said('eRotate.entry.1.key', 'client-1', lists)],
       ['Ann Ames', 'Orders'],
       'E. and so has a setting\'s person, and a pair\'s client (#3524)');
  log.debug('Leaving names().');
}

function sent(t) {
  log.debug('Entering sent().');
  same(t, WebAnswers.withoutSearch({ action: 'transmit', subject: '{}',
    'fgfind.lSubject.one': 'ann', 'fgkind.lSubject.one': 'people',
    'fgpage.lSubject.one': '2' }), { action: 'transmit', subject: '{}' },
  'F. a form is sent without what was typed in a search');
  same(t, [{ fgsearch: 'sAccess' }, { fgadd: 'lSubject.one|ann' },
           { fgsearch: 'xSubject' }, { user: 'ann' }]
    .map(WebAnswers.isLiveSearch), [true, true, false, false],
  'F. and a press of these is told from another page\'s');
  log.debug('Leaving sent().');
}

async function run(t) {
  log.debug('Entering run().');
  drawn(t);
  await values(t);
  await inPlace(t);
  await subjects(t);
  await names(t);
  sent(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'console_live_fields',
  describe: 'a setting or a form\'s field that names something is searched ' +
            'for where it stands (#3028)',
  run: run
};
