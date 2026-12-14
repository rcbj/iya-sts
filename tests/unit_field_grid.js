// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_field_grid.js
//
// ===========================================================================
// A FIELD-GRID SAVE'S ATTRIBUTES ARE EACH ATOMIC (ASVS 5.0.0 2.3.3, #1590
// P7, rcbj's Q4).
//
// Both saves edit a list one value at a time, and a refusal of one value
// after another was written left the attribute half-changed. Each
// attribute is now a savepoint of the request's unit; a person's whole
// save is one too, since #1555 made it all or nothing.
//
//   A  a person's save with a refused REMOVAL, inside a unit: the list is
//      exactly as it was, the save's other attribute too, and the answer is
//      "nothing was saved" (STS-ADMIN-0839) with nothing left un-restored
//   B  a person's accepted save commits with its unit, and is undone whole
//      when the unit around it is rolled back (a store failure)
//   C  an application's save keeps partial success: the refused attribute
//      (its remove written before its add was refused) is exactly as it
//      was, and the accepted one is saved and reported
//   D  outside a unit both saves still answer as they did
//   E  CONCURRENCY: twenty units saving twenty people at once, every other
//      one with a refused value: each refused person is untouched and each
//      accepted one saved
//
// The editor and the registry are doubles over a store the write scope
// remembers, so what a rollback restores is read back from that store.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'unit_field_grid',
  level: process.env.LOG_LEVEL || 'info' });

// The editor double: `title` holds one value, `mobile` a list. A removal of
// `stuck` and a title of `bad` are refused, after whatever came before.
function personEditorOver(store) {
  log.debug("Entering personEditorOver().");
  const attributesOf = function (who) {
    const held = store.get(who) || { title: [], mobile: [] };
    return [
      { name: 'title', values: held.title.slice(), editable: true,
        multi: false },
      { name: 'mobile', values: held.mobile.slice(), editable: true,
        multi: true }
    ];
  };
  const editor = {
    calls: 0,
    editorFor: function (who) {
      return store.get(who) ? { attributes: attributesOf(who) } : null;
    },
    update: function (who, change) {
      editor.calls += 1;
      const held = JSON.parse(JSON.stringify(store.get(who)));
      const name = change.attribute;
      if (!held[name]) {
        return { ok: false, errors: [name + ' is not edited here.'] };
      }
      if (change.mode === 'set') {
        if (change.value === 'bad') {
          return { ok: false, errors: ['title: bad is refused.'] };
        }
        held[name] = change.value ? [change.value] : [];
      } else if (change.mode === 'add') {
        held[name].push(change.value);
      } else {
        if (change.value === 'stuck') {
          return { ok: false, errors: ['mobile: stuck cannot be removed.'] };
        }
        held[name] = held[name].filter(function (one) {
          return one !== change.value;
        });
      }
      store.set(who, held);
      return { ok: true };
    }
  };
  log.debug("Leaving personEditorOver().");
  return editor;
}

// The registry double: `description` is set, `redirect` a list whose
// removes go before its adds, and an add of `bad` is refused.
function applicationsOver(store) {
  log.debug("Entering applicationsOver().");
  const registry = {
    LONG_TEXT_ATTRIBUTES: [],
    get: function (id) {
      const fields = store.get(id);
      return fields ? { identifier: id, fields: fields } : null;
    },
    editableAttributes: function () {
      return [{ name: 'description', editable: 'set' },
              { name: 'redirect', editable: 'add' }];
    },
    isHostedSessionClient: function () { return false; },
    hostedBoundAttribute: function () { return false; },
    authMethodsProblem: function () { return ''; },
    primaryNameAttributes: function () { return []; },
    writeOauthConfidential: function () { return { changed: false }; },
    updateApplication: function (id, change) {
      const fields = JSON.parse(JSON.stringify(store.get(id)));
      const name = change.attribute;
      if (change.mode === 'set') {
        fields[name] = change.value ? [change.value] : [];
      } else if (change.mode === 'add') {
        if (change.value === 'bad') {
          return { ok: false, errors: ['redirect: bad is refused.'] };
        }
        fields[name] = (fields[name] || []).concat([change.value]);
      } else {
        fields[name] = (fields[name] || []).filter(function (one) {
          return one !== change.value;
        });
      }
      store.set(id, fields);
      return { ok: true };
    }
  };
  log.debug("Leaving applicationsOver().");
  return registry;
}

// Runs `fn` as a request's unit and ends it as `outcome`.
async function inUnit(scope, name, outcome, fn) {
  log.debug("Entering inUnit(). " + name);
  const u = scope.begin(name, null);
  const out = await scope.run(u, fn);
  scope.end(u, outcome, 'the test');
  log.debug("Leaving inUnit().");
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  // THE COMPOSITION ROOT FIRST: requiring a module that installs a default
  // instance before it would make the root's own install refuse.
  require('../common/protocol_stack');
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const errorCodes = require('../common/error_codes');
  const { AdminActions } = require('../admin-core/admin_actions');
  await realms.run(realms.DEFAULT_REALM, async function () {
    const people = realms.map({ persist: 'test.p7.people' });
    const apps = realms.map({ persist: 'test.p7.apps' });
    const editor = personEditorOver(people);
    const registry = applicationsOver(apps);
    const actions = new AdminActions(Object.assign(
      AdminActions.defaultDeps(), { personEditor: editor,
                                    applications: registry }));
    const save = function (who, fields) {
      return actions.updatePersonFields(who, { fields: fields },
                                        { actor: 'tester', via: 'api' });
    };
    const held = function (who) {
      return JSON.stringify(people.get(who));
    };

    // A. A REFUSED REMOVAL, INSIDE A UNIT.
    people.set('p-a', { title: ['Engineer'], mobile: ['one', 'stuck'] });
    const before = held('p-a');
    let calls = 0;
    const refused = await inUnit(scope, 'A', 'commit', function () {
      const out = save('p-a', { title: 'Lead', mobile: ['two'] });
      calls = editor.calls;
      return out;
    });
    t.check(refused.ok === false &&
            errorCodes.codeOf(refused) === 'STS-ADMIN-0839' &&
            refused.changed.length === 0 &&
            /^Nothing was saved/.test(refused.errors[0]),
            'A. a save with a refused removal answers that nothing was ' +
            'saved (0839), with nothing left un-restored',
            JSON.stringify(refused));
    t.equal(held('p-a'), before, 'A. and the person is exactly as before: ' +
            'the list\'s add and remove, and the other attribute, undone');
    t.equal(editor.calls, calls, 'A. the savepoint\'s rollback put it ' +
            'back, not a second round of edits');

    // B. AN ACCEPTED SAVE COMMITS WITH ITS UNIT, AND ROLLS BACK WITH IT.
    people.set('p-b', { title: [], mobile: ['one'] });
    const accepted = await inUnit(scope, 'B', 'commit', function () {
      return save('p-b', { title: 'Lead', mobile: ['one', 'two'] });
    });
    t.check(accepted.ok && held('p-b') === JSON.stringify(
      { title: ['Lead'], mobile: ['one', 'two'] }),
            'B. an accepted save is written and committed',
            JSON.stringify(accepted) + ' ' + held('p-b'));
    people.set('p-c', { title: [], mobile: ['one'] });
    const cBefore = held('p-c');
    await inUnit(scope, 'B failed', 'abort', function () {
      return save('p-c', { title: 'Lead', mobile: ['two'] });
    });
    t.equal(held('p-c'), cBefore, 'B. and a save whose unit fails at the ' +
            'store saves nothing, every accepted attribute undone');

    // C. AN APPLICATION'S SAVE KEEPS PARTIAL SUCCESS.
    apps.set('app-c', { description: ['old'], redirect: ['https://a'] });
    const partial = await inUnit(scope, 'C', 'commit', function () {
      return actions.updateApplicationFields('app-c', { fields: {
        description: 'new', redirect: ['bad'] } }, null, 'tester');
    });
    t.check(partial.ok === false &&
            errorCodes.codeOf(partial) === 'STS-ADMIN-0836' &&
            partial.changed.join() === 'description',
            'C. an application save reports the attribute saved and the ' +
            'one refused (0836)', JSON.stringify(partial));
    t.equal(JSON.stringify(apps.get('app-c')),
            JSON.stringify({ description: ['new'],
                             redirect: ['https://a'] }),
            'C. the refused list is exactly as it was, its remove undone ' +
            'with its refused add, and the accepted attribute is saved');

    // D. OUTSIDE A UNIT, AS BEFORE.
    people.set('p-d', { title: ['Engineer'], mobile: ['one'] });
    const outside = save('p-d', { title: 'bad', mobile: ['one', 'two'] });
    t.check(outside.ok === false &&
            errorCodes.codeOf(outside) === 'STS-ADMIN-0839' &&
            held('p-d') === JSON.stringify({ title: ['Engineer'],
                                             mobile: ['one'] }),
            'D. outside a unit a refused save is still put back by hand',
            JSON.stringify(outside) + ' ' + held('p-d'));

    // E. TWENTY SAVES AT ONCE.
    const N = 20;
    let release = null;
    const gate = new Promise(function (resolve) {
      release = resolve;
    });
    const runs = [];
    for (let i = 0; i < N; i += 1) {
      const who = 'p-e-' + i;
      people.set(who, { title: [], mobile: ['one', 'stuck'] });
      runs.push((async function () {
        await gate;
        return inUnit(scope, 'E ' + i, 'commit', async function () {
          await Promise.resolve();
          return save(who, i % 2 === 0
            ? { title: 'T' + i, mobile: ['one', 'stuck', 'x' + i] }
            : { title: 'T' + i, mobile: ['y' + i] });
        });
      })());
    }
    release();
    await Promise.all(runs);
    const wrong = [];
    for (let i = 0; i < N; i += 1) {
      const want = i % 2 === 0
        ? { title: ['T' + i], mobile: ['one', 'stuck', 'x' + i] }
        : { title: [], mobile: ['one', 'stuck'] };
      if (held('p-e-' + i) !== JSON.stringify(want)) {
        wrong.push(i + ': ' + held('p-e-' + i));
      }
    }
    t.check(!wrong.length, 'E. of twenty saves raced, every refused ' +
            'person is untouched and every accepted one saved',
            wrong.join('; '));
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_field_grid',
  describe: 'a field-grid save\'s attributes are each atomic (#1590 P7): ' +
            'a refused removal leaves the list as it was, a person\'s save ' +
            'is all or nothing through its savepoint, an application\'s ' +
            'keeps partial success, and a store failure saves nothing',
  run: run
};
