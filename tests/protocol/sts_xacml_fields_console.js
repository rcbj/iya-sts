// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_xacml_fields_console.js
//
// ===========================================================================
// PROTOCOLS → XACML: WHAT A FIELD NAMES IS SEARCHED FOR (#3028), IN A BROWSER.
//
// A throwaway realm with an administrator, a person, a group, two
// applications and a role. On the pages, as that administrator:
//
//   1. a template's roles are found and added to the list beside one that was
//      typed and is not in this realm, and the policy has both;
//   2. a rule's value is searched for as what its attribute holds: a role
//      there, and a group in a membership, whose name stands beside it;
//   3. the applications an AuthZEN caller may ask about, two of them, one
//      whose identifier has a space in it, and the caller by the entry;
//   4. a decision is asked about a username that was found, and a search
//      asks for no decision;
//   5. a refused form keeps what was entered, under the refusal;
//   6. each search leaves its own tab open, with the keyboard in it, and
//      Enter in it searches;
//   7. on other pages a field is searched where it stands: a setting takes a
//      group and a role while another box keeps what was typed, a RISC
//      event is sent about the person found, with a reason from the list;
//   8. the owner of a resource is stored in a policy as the person's subject,
//      with their name beside it, and an agent's owner as the entry.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold.
//
// `local: true`: the page is ours. The runner removes the realm when the job
// passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_xacml_fields_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('xfld' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const PAGE = '/admin/xacml';
const ROLE = 'readers-' + STAMP.toLowerCase();
const OUTSIDE = 'not-of-this-realm';
const POLICY = 'fields-' + STAMP.toLowerCase();
const GROUP = 'payers-' + STAMP.toLowerCase();
const ONE = 'ledger-' + STAMP.toLowerCase();
const TWO = 'pay roll ' + STAMP.toLowerCase();
const ROLE_ID = 'urn:sts:xacml:role';
// A form's own button, as somebody sees it. Its first one is for Enter, which
// searches while the keyboard is in a search.
const OWN = 'button[type=submit]:not([name]):not(.default-submit)';

// And that of a form on another page, which says no type.
const PLAIN = 'button:not([type]):not([name]):not([formaction])';

let checks = 0;
const failed = [];

function check(what, fn) {
  log.debug('Entering check().');
  checks += 1;
  try {
    fn();
    log.info('  ok ' + what);
  } catch (e) {
    log.error('  NOT ' + what + ': ' + ((e && e.message) || e));
    failed.push(what);
  }
  log.debug('Leaving check().');
}

// The form that has a field's search, found by the field's cell.
function formOf(token) {
  log.debug('Entering formOf().');
  log.debug('Leaving formOf().');
  return 'form:has([id="fgc-' + token + '"])';
}

function valueOf(who, token, name) {
  log.debug('Entering valueOf().');
  log.debug('Leaving valueOf().');
  return who.script('return Array.from(document.querySelectorAll(' +
    'arguments[0])).map(function (one) { return one.value; })' +
    '.filter(Boolean);', '[id="fgc-' + token + '"] input[name="' + name +
    '"]');
}

// Finds something with a field's search and takes the one row that has
// `value`, whatever its capitals. What the press left is answered too.
async function choose(who, token, text, value, which) {
  log.debug('Entering choose(). ' + token);
  const cell = '[id="fgc-' + token + '"]';
  if (which) {
    await who.script('document.querySelector(arguments[0]).checked = true;',
                     cell + ' input[type=radio][value="' + which + '"]');
  }
  await who.press('the search of ' + token, { form: formOf(token),
    values: { ['fgfind.' + token]: text },
    button: cell + ' [name=fgsearch]' });
  const seen = await who.script('const cell = document.querySelector(' +
    'arguments[0]); return { open: !!cell && !!cell.offsetParent, ' +
    'focus: !!cell && cell.contains(document.activeElement), rows: ' +
    'Array.from(cell ? cell.querySelectorAll("[name=fgadd]") : [])' +
    '.map(function (b) { return b.value; }) };', cell);
  const one = seen.rows.find((row) =>
    row.toLowerCase() === (token + '|' + value).toLowerCase());
  assert.ok(one, text + ' was not found for ' + token + ': ' +
    seen.rows.join(' '));
  await who.press('choosing for ' + token, { form: formOf(token),
    button: cell + ' [name=fgadd][value="' + one + '"]' });
  log.debug('Leaving choose().');
  return seen;
}

// The same on a page that is not drawn again: the results come in the cell.
async function chooseHere(who, token, text, value) {
  log.debug('Entering chooseHere(). ' + token);
  const cell = '[id="fgc-' + token + '"]';
  await who.script('const cell = document.querySelector(arguments[0]); ' +
    'cell.querySelector("input[type=text]").focus(); ' +
    'cell.querySelector("[data-fg-find]").value = arguments[1]; ' +
    'cell.querySelector("[name=fgsearch]").click();', cell, text);
  const wait = async function (what, args) {
    log.debug('Entering wait().');
    let got = false;
    for (let i = 0; i < 80 && !got; i += 1) {
      got = await who.script(what, ...args);
      if (!got) {
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
    log.debug('Leaving wait().');
    return got;
  };
  assert.ok(await wait('const b = Array.from(document.querySelectorAll(' +
    'arguments[0] + " [name=fgadd]")).find((one) => one.value.toLowerCase()' +
    ' === arguments[1]); if (b) { b.click(); } return !!b;',
  [cell, (token + '|' + value).toLowerCase()]),
  text + ' was not found for ' + token);
  // A list's search stays open, for the next one.
  assert.ok(await wait('return document.querySelector(arguments[0] + ' +
    '" input[type=text]").value.toLowerCase().indexOf(arguments[1]) >= 0;',
  [cell, value.toLowerCase()]),
  'the choice for ' + token + ' is not in its box');
  log.debug('Leaving chooseHere().');
}

// The name beside a box, once it is there: it is looked up.
async function named(who, token) {
  log.debug('Entering named(). ' + token);
  let name = '';
  for (let i = 0; i < 40 && !name; i += 1) {
    name = await who.script('const b = document.getElementById(' +
      'arguments[0]); const line = b && b.nextElementSibling;' +
      ' return line ? line.textContent : "";', 'fgv-' + token);
    if (!name) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  log.debug('Leaving named(). ' + name);
  return name;
}

async function template(who, w) {
  log.debug('Entering template().');
  const token = 'xRoles.rbac.adminRoles';
  await who.open(PAGE + '#xacml-tab-policies');
  await who.script('document.querySelector(arguments[0]).value = ' +
    'arguments[1];', '[id="fgc-' + token + '"] [name=p_adminRoles]', OUTSIDE);
  const seen = await choose(who, token, ROLE, ROLE);
  const held = await valueOf(who, token, 'p_adminRoles');
  await who.press('the template', { form: formOf(token), button: OWN,
    values: { name: POLICY } });
  const problem = (await who.told()).error;
  w.tree = async () => {
    const got = await kit.call('GET', BASE + '/admin-api/xacml/editor?policy=' +
                               encodeURIComponent(POLICY));
    assert.strictEqual(got.status, HttpStatus.OK, got.text + ' ' + problem);
    return got.json.tree;
  };
  const roles = (await w.tree()).filter((row) => row.kind === 'match' &&
    row.edit.node.reference.attributeId === ROLE_ID)
    .map((row) => row.edit.node.value.lexical);
  check('1. a role is found and added to the one that was typed', function () {
    assert.deepStrictEqual(held, [OUTSIDE + ', ' + ROLE]);
  });
  check('1. and the policy names both', function () {
    assert.strictEqual(problem, '');
    assert.deepStrictEqual(roles, [OUTSIDE, ROLE]);
  });
  check('6. the search leaves its tab open and the keyboard in it',
    function () {
      assert.deepStrictEqual([seen.open, seen.focus], [true, true]);
    });
  await kit.admin(BASE, '/xacml/set-root', { name: POLICY });
  const decided = async (subject) => (await kit.call('GET', BASE +
    '/admin-api/xacml/decide?' + new URLSearchParams({ subject: subject,
      action: 'DELETE', resource: ONE }))).json.decision;
  const answers = [await decided(w.ann.username),
                   await decided(w.admin.username)];
  check('1. a holder of the role is permitted, and nobody else', function () {
    assert.deepStrictEqual(answers, ['Permit', 'Deny']);
  });
  const shown = await who.open(PAGE + '#xacml-tab-policies').then(() =>
    who.script(`const box = document.querySelector('[name=p_roleAttribute]');
      const find = document.querySelector('[id="fgc-${token}"] .fg-find');
      box.closest('details').open = true;
      // A search is shown while its field is in use.
      const seen = () => {
        find.parentNode.querySelector('[name=p_adminRoles]').focus();
        return [box, find].map((one) =>
          getComputedStyle(one).display !== 'none');
      };
      const first = seen();
      document.querySelector('[name=xroles][value=attribute]').click();
      return first.concat(seen());`));
  check('1. another attribute is typed, with no search for roles', function () {
    assert.deepStrictEqual(shown, [false, true, true, false]);
  });
  log.debug('Leaving template().');
}

async function editor(who, w) {
  log.debug('Entering editor().');
  const at = PAGE + '?policy=' + encodeURIComponent(POLICY) +
    '#xacml-tab-editor';
  const first = (await w.tree()).find((row) => row.kind === 'match' &&
    row.edit.node.value.lexical === OUTSIDE);
  await who.open(at);
  const role = 'xMatch-role.' + first.path;
  const seen = await choose(who, role, ROLE, ROLE);
  const before = (await w.tree()).find((row) => row.path === first.path)
    .edit.node.value.lexical;
  await who.press('the match', { form: formOf(role), button: OWN });
  const after = (await w.tree()).find((row) => row.path === first.path)
    .edit.node.value.lexical;
  check('2. a role is chosen for a rule, and written by Update alone',
    function () {
      assert.deepStrictEqual([seen.open, before, after],
                             [true, OUTSIDE, ROLE]);
    });
  await kit.admin(BASE, '/xacml/edit-match', { policy: POLICY,
    path: first.path, attributeId: 'memberOf' });
  await who.open(at);
  const group = 'xMatch-group.' + first.path;
  await choose(who, group, GROUP, w.group);
  const name = await named(who, group);
  await who.press('the match', { form: formOf(group), button: OWN });
  const node = (await w.tree()).find((row) => row.path === first.path)
    .edit.node;
  check('2. and a group for a membership, with its name beside it',
    function () {
      assert.strictEqual(name, GROUP);
      assert.strictEqual(node.value.lexical.toLowerCase(),
                         w.group.toLowerCase());
    });
  log.debug('Leaving editor().');
}

async function scope(who, w) {
  log.debug('Entering scope().');
  await who.open(PAGE + '#xacml-tab-authzen');
  await choose(who, 'xCaller.scope', w.ann.username, w.annDn);
  const name = await named(who, 'xCaller.scope');
  await choose(who, 'xScope', ONE, ONE);
  await choose(who, 'xScope', TWO, TWO);
  const other = await valueOf(who, 'xCaller.callbacks', 'caller');
  await who.press('the scope', { form: formOf('xScope'), button: OWN });
  const problem = (await who.told()).error;
  const looked = (await kit.call('GET', BASE + '/admin-api/xacml/authzen?' +
    'caller=' + encodeURIComponent(w.ann.username))).json.looked;
  check('3. a caller by the entry, and two applications', function () {
    assert.strictEqual(problem, '');
    assert.deepStrictEqual(looked.applications.slice().sort(),
                           [ONE, TWO].sort());
  });
  check('3. the caller\'s name stands beside the entry\'s, in that form alone',
    function () {
      assert.ok(name && name !== 'Nothing in this realm has this id.', name);
      assert.deepStrictEqual(other, []);
    });
  log.debug('Leaving scope().');
}

async function decision(who, w) {
  log.debug('Entering decision().');
  await who.open(PAGE + '#xacml-tab-decide');
  // Enter in the search box presses the form's first button.
  await who.press('Enter in the search', { form: formOf('xSubject'),
    values: { 'fgfind.xSubject': 'x' }, button: '[id="fgc-xSubject"] ' +
      '[name=fgsearch]' });
  await who.script('const box = document.getElementById("fgq-xSubject"); ' +
    'box.value = arguments[0]; box.focus();', w.ann.username);
  await who.press('Enter in the search', { form: formOf('xSubject'),
                                           button: '.default-submit' });
  const rows = await who.script('return Array.from(document' +
    '.querySelectorAll("[id=\\"fgc-xSubject\\"] [name=fgadd]"))' +
    '.map(function (b) { return b.value; });');
  await choose(who, 'xSubject', ONE, ONE, 'applications');
  const application = await valueOf(who, 'xSubject', 'subject');
  await choose(who, 'xSubject', w.ann.username, w.ann.username, 'people');
  await choose(who, 'xResource', ONE, ONE);
  const unasked = await who.script('return location.search;');
  await who.press('the question', { form: formOf('xSubject'), button: OWN,
                                    values: { action: 'read' } });
  const asked = new URLSearchParams(await who.script(
    'return location.search;'));
  const tiles = await who.script('return document.querySelectorAll(' +
    '"#xacml-tab-decide .tiles").length;');
  const kept = await valueOf(who, 'xSubject', 'subject');
  check('6. Enter in a search searches', function () {
    assert.deepStrictEqual(rows, ['xSubject|' + w.ann.username]);
  });
  check('4. a search asks for no decision', function () {
    assert.deepStrictEqual([application, unasked], [[ONE], '']);
  });
  check('4. a decision about the username and the application found',
    function () {
      assert.deepStrictEqual(Array.from(asked.entries()).sort(),
        [['action', 'read'], ['resource', ONE],
         ['subject', w.ann.username]]);
      assert.deepStrictEqual([tiles, kept], [1, [w.ann.username]]);
    });
  log.debug('Leaving decision().');
}

async function refusal(who, w) {
  log.debug('Entering refusal().');
  await who.open(PAGE + '#xacml-tab-peps');
  await choose(who, 'xPepName', w.ann.username, w.ann.username);
  await choose(who, 'xBound.credential', ONE, ONE);
  await who.press('a request that is none', {
    form: formOf('xPepName'), button: OWN, values: { csr: 'no request' } });
  const said = await who.shows('.shell .flash .warn');
  const kept = [await valueOf(who, 'xPepName', 'name'),
                await valueOf(who, 'xBound.credential', 'application'),
                await who.script('return document.querySelector(' +
                  '"textarea[name=csr]").value;')];
  check('5. a refused form keeps what was entered, and says why', function () {
    assert.ok(said, 'the page says nothing');
    assert.deepStrictEqual(kept, [[w.ann.username], [ONE], 'no request']);
  });
  log.debug('Leaving refusal().');
}

async function elsewhere(who, w) {
  log.debug('Entering elsewhere().');
  const boxes = () => who.script('return ["delegation-protectedGroups", ' +
    '"delegation-actorRole"].map(function (one) { ' +
    'const box = document.getElementById("cfg-" + one); ' +
    'return box ? box.value : null; });');
  await who.open('/admin/delegation-settings');
  await who.script('const box = document.getElementById(' +
    '"cfg-delegation-protectedGroups"); box.value = arguments[0]; ' +
    'box.dispatchEvent(new Event("input", { bubbles: true }));', OUTSIDE);
  await chooseHere(who, 'sActorRole', ROLE, ROLE);
  await chooseHere(who, 'sProtected', GROUP, GROUP);
  const before = await boxes();
  await who.press('the settings', { form: formOf('sActorRole'),
                                    button: PLAIN });
  await who.open('/admin/delegation-settings');
  const after = await boxes();
  check('7. a setting takes a group and a role, and keeps what was typed',
    function () {
      const want = [OUTSIDE + ', ' + GROUP, ROLE];
      assert.deepStrictEqual(before.slice(0, 2), want);
      assert.deepStrictEqual(after.slice(0, 2).map((one) =>
        String(one).replace(/, */g, ', ')), want);
    });
  await who.open('/admin/ssf#ssf-tab-risc');
  await chooseHere(who, 'lAccount', w.ann.username, w.ann.username);
  await who.script('const list = document.querySelector(' +
    '"select[data-field=reason_user]"); list.value = "reported"; ' +
    'list.dispatchEvent(new Event("change", { bubbles: true }));');
  const sent = await who.script('const f = document.querySelector(' +
    'arguments[0]); return [f.elements.account_id.value, ' +
    'f.elements.reason_admin.value, f.elements.reason_user.value];',
  formOf('lAccount'));
  await who.press('the event', { form: formOf('lAccount'), button: PLAIN });
  const said = await who.told();
  check('7. an event is about the person found, for a reason of the list',
    function () {
      assert.deepStrictEqual(sent, [w.ann.username, '',
                                    'Somebody reported a problem.']);
      assert.strictEqual(said.error, '');
    });
  log.debug('Leaving elsewhere().');
}

async function owners(who, w) {
  log.debug('Entering owners().');
  const node = (await w.tree()).find((row) => row.kind === 'match');
  const at = PAGE + '?policy=' + encodeURIComponent(POLICY) +
    '#xacml-tab-editor';
  const stored = async () => (await w.tree()).find((row) =>
    row.path === node.path).edit.node.value.lexical;
  const as = async function (attribute, field) {
    log.debug('Entering as(). ' + attribute);
    await kit.admin(BASE, '/xacml/edit-match', { policy: POLICY,
      path: node.path, attributeId: attribute });
    await who.open(at);
    const token = field + '.' + node.path;
    // The row is found by the username, and what is stored is not that.
    await choose(who, token, w.ann.username, field === 'xMatch-party'
      ? w.annDn : w.ann.username);
    const name = await named(who, token);
    await who.press('the match', { form: formOf(token), button: OWN });
    log.debug('Leaving as().');
    return [await stored(), name];
  };
  const resource = await as('urn:sts:xacml:uma:owner', 'xMatch-subjectid');
  const agent = await as('urn:sts:xacml:agent:owner', 'xMatch-party');
  const subject = (await kit.call('GET', BASE + '/admin-api/users?user=' +
    encodeURIComponent(w.ann.username))).json.subject;
  check('8. a resource\'s owner is the subject, with the name beside it',
    function () {
      assert.ok(/^urn:uuid:/.test(subject), subject);
      assert.deepStrictEqual(resource, [subject, w.ann.username]);
    });
  check('8. and an agent\'s owner is the entry', function () {
    assert.strictEqual(agent[0], w.annDn);
    assert.ok(agent[1] && !/^Nothing/.test(agent[1]), agent[1]);
  });
  log.debug('Leaving owners().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'XACML fields',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  const person = async function (name, role) {
    log.debug('Entering person(). ' + name);
    const username = name + '-' + STAMP.toLowerCase();
    const password = 'Fields-' + kit.stamp() + '-9a!B';
    await registry.ensurePerson(BASE, username, password);
    if (role) {
      await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
    }
    log.debug('Leaving person().');
    return people.person({ base: BASE, name: name, username: username,
                           password: password });
  };
  try {
    w.ann = await person('ann');
    w.admin = await person('admin', 'write');
    w.annDn = await kit.personDn(BASE, w.ann.username);
    await kit.admin(BASE, '/groups/create', { group: GROUP });
    const groups = await kit.call('GET', BASE + '/admin-api/groups?q=' + GROUP);
    assert.strictEqual(groups.status, HttpStatus.OK, groups.text);
    w.group = groups.json.groups[0].dn;
    for (const id of [ONE, TWO]) {
      await kit.admin(BASE, '/applications/create', { identifier: id,
        kind: 'oauth2-resource-server', name: 'The ' + id,
        protocols: ['oauth2'],
        fields: { oauthAudience: ['https://' + id.replace(/ /g, '-') +
                                  '.example.com'] } });
    }
    await kit.admin(BASE, '/roles/create-role', { role: ROLE });
    await kit.admin(BASE, '/roles/add-member', { role: ROLE,
      kind: 'user', member: w.ann.username });
    await template(w.admin, w);
    await editor(w.admin, w);
    await scope(w.admin, w);
    await decision(w.admin, w);
    await refusal(w.admin, w);
    await owners(w.admin, w);
    await elsewhere(w.admin, w);
  } finally {
    if (w.admin) {
      await w.admin.close();
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 17, 'only ' + checks + ' checks ran');
  log.info('sts_xacml_fields_console: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_xacml_fields_console failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
