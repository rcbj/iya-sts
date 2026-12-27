// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_reason_field.js
//
// ===========================================================================
// THE REASON FOR AN ACT, CHOSEN FROM A LIST (#3322): the control the console
// and the portal share, `common/web_reason_field.ts`.
//
// 1. Nothing is chosen beforehand, each kind of act has its own reasons, and
//    each reason has its words in all ten languages.
// 2. What is sent is one English text in every language, and it is shown in
//    the reader's. The English catalog says what is stored.
// 3. "Other" opens the box, which holds the form only where a reason is
//    required.
// 4. What was chosen or typed is there again when the page is drawn again.
// 5. A form with two reasons keeps them apart.
// 6. The console and the portal have its rules in their stylesheets.
// 7. An instant is drawn for a reader, on every agent page.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const messages = require('../common/web_messages');
const ReasonField = require('../common/web_reason_field');
const ConsoleKit = require('../admin-ui/web_kit');
const PortalKit = require('../portal/web_portal_kit');

const log = require('bunyan').createLogger({ name: 'web_reason_field',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const LOCALES = path.join(ROOT, 'common', 'locales', 'reasons');
const LANGUAGES = ['ar', 'de', 'en', 'es', 'fil', 'fr', 'hi', 'sv',
                   'zh-Hans', 'zh-Hant'];

function catalog(language) {
  log.debug('Entering catalog(). ' + language);
  log.debug('Leaving catalog().');
  return JSON.parse(fs.readFileSync(path.join(LOCALES, language + '.json'),
                                    'utf8'));
}

// A module as it was written, or as the image has it.
function source(name) {
  log.debug('Entering source(). ' + name);
  const file = path.join(ROOT, name);
  log.debug('Leaving source().');
  return fs.readFileSync(fs.existsSync(file + '.ts') ? file + '.ts'
    : file + '.js', 'utf8');
}

function translator(language) {
  log.debug('Entering translator(). ' + language);
  const flat = {};
  const words = catalog(language);
  Object.keys(words).forEach(function (key) {
    flat['reasons.' + key] = words[key];
  });
  log.debug('Leaving translator().');
  return messages.WebTranslator.fromData({ locale: language,
    catalogs: { [language]: flat, en: flat } });
}

// The drawn control as a browser has it.
function drawn(html) {
  log.debug('Entering drawn().');
  const text = /<input type="text" name="reason"[^>]*>/.exec(html)[0];
  const field = { value: (/value="([^"]*)"/.exec(text) || [])[1] || '',
    hidden: / hidden/.test(text), required: / required/.test(text),
    focused: 0, focus: function () {
      this.focused += 1;
    } };
  const head = /<select([^>]*)>/.exec(html)[1];
  const options = Array.from(html.matchAll(
    /<option value="([^"]*)"( selected)?>([^<]*)</g)).map(function (one) {
    return { value: one[1], selected: !!one[2], text: one[3] };
  });
  let changed = null;
  const list = { value: (options.find((one) => one.selected) ||
    options[0]).value, options: options, required: / required/.test(head),
  form: { elements: { reason: field } },
  getAttribute: (name) => (new RegExp(name + '="([^"]*)"').exec(head) ||
    [])[1],
  addEventListener: (name, fn) => {
    changed = fn;
  } };
  log.debug('Leaving drawn().');
  return { doc: { querySelectorAll: () => [list] }, list: list, field: field,
    choose: function (value) {
      list.value = value;
      changed();
    } };
}

function tables(t) {
  log.debug('Entering tables().');
  const kinds = Object.keys(ReasonField.KINDS);
  const known = Object.keys(ReasonField.SENTENCES);
  const used = new Set([].concat(...kinds.map((one) =>
    ReasonField.KINDS[one])));
  t.check(known.every((one) => used.has(one)) &&
    Array.from(used).every((one) => known.indexOf(one) >= 0),
  '1. every reason is offered somewhere, and every one offered has a sentence');
  t.check(Object.values(ReasonField.ACTS).every((one) =>
    kinds.indexOf(one) >= 0), '1. every act is of a kind there is');
  t.equal(new Set(Object.values(ReasonField.SENTENCES)).size, known.length,
          '1. no two reasons are stored alike');
  LANGUAGES.forEach(function (language) {
    const words = catalog(language);
    t.check(known.concat('choose', 'other', 'otherText').every((one) =>
      !!words[one]) && Object.keys(words).length === known.length + 3,
    '1. ' + language + ' has the words of each');
  });
  const html = ReasonField.control('suspend', translator('en'), { max: 9 });
  const page = drawn(html);
  t.check(page.list.value === '' && page.field.value === '' &&
    page.list.options[0].text === 'Choose a reason' &&
    page.list.options[page.list.options.length - 1].value === 'other',
  '1. the list starts with nothing chosen and ends with Other', html);
  t.check(page.list.options.length !== drawn(ReasonField.control('hold',
    translator('en'), { max: 9 })).list.options.length ||
    ReasonField.KINDS.pause.join() !== ReasonField.KINDS.hold.join(),
  '1. a hold has other reasons than a suspension');
  log.debug('Leaving tables().');
}

function stored(t) {
  log.debug('Entering stored().');
  const words = catalog('en');
  t.check(Object.keys(ReasonField.SENTENCES).every((one) =>
    words[one] === ReasonField.SENTENCES[one]),
  '2. the English page says what is stored');
  LANGUAGES.forEach(function (language) {
    const T = translator(language);
    const page = drawn(ReasonField.control('hold', T, { max: 1024 }));
    ReasonField.wire(page.doc);
    page.choose('away');
    t.equal(page.field.value, 'The person responsible is away.',
            '2. chosen in ' + language + ', it is sent in English');
    t.equal(ReasonField.said(page.field.value, T), catalog(language).away,
            '2. and shown in ' + language);
  });
  t.equal(ReasonField.said('typed <b>', translator('de')), 'typed <b>',
          '2. a reason somebody typed is shown as it is');
  t.equal(ReasonField.said(undefined, translator('de')), '',
          '2. and none is nothing');
  log.debug('Leaving stored().');
}

function other(t) {
  log.debug('Entering other().');
  const T = translator('en');
  [true, false].forEach(function (required) {
    const page = drawn(ReasonField.control('tokenBack', T,
      { max: 256, required: required }));
    t.equal(ReasonField.wire(page.doc), 1, '3. the list is wired');
    t.check(page.field.hidden && !page.field.required &&
      page.list.required === required,
    '3. the box is hidden and holds nothing up; required: ' + required);
    page.choose('other');
    t.check(!page.field.hidden && page.field.value === '' &&
      page.field.focused === 1 && page.field.required === required,
    '3. Other opens an empty box, asked for: ' + required);
    page.choose('found');
    t.check(page.field.hidden && !page.field.required &&
      page.field.value === 'It was found again.',
    '3. another choice closes it');
    page.choose('');
    t.equal(page.field.value, '', '3. and no choice sends no reason');
  });
  log.debug('Leaving other().');
}

// Two reasons in one form (#3028), each posted under a name of its own.
function several(t) {
  log.debug('Entering several().');
  const T = translator('sv');
  const of = function (name) {
    log.debug('Entering of(). ' + name);
    const html = ReasonField.control('signal', T, { max: 9, name: name });
    const page = drawn(html.replace('name="' + name + '"', 'name="reason"'));
    log.debug('Leaving of().');
    return { page: page, html: html };
  };
  const one = of('reason_admin');
  const two = of('reason_user');
  const elements = { reason_admin: one.page.field,
                     reason_user: two.page.field };
  const lists = [one.page.list, two.page.list];
  lists.forEach((list) => {
    list.form = { elements: elements };
  });
  t.equal(ReasonField.wire({ querySelectorAll: () => lists }), 2,
          '5. both lists of a form are wired');
  two.page.choose('stolen');
  t.check(one.page.field.value === '' &&
    two.page.field.value === ReasonField.SENTENCES.stolen,
  '5. a choice fills its own text and not the other one');
  t.check(/ name="reason_user"/.test(two.html) &&
    !/ name="reason"/.test(two.html), '5. which is posted under its name');
  log.debug('Leaving several().');
}

function again(t) {
  log.debug('Entering again().');
  const T = translator('en');
  const drawnWith = (held) => drawn(ReasonField.control('hold', T,
    { max: 1024, held: held }));
  const chosen = drawnWith('It is being investigated.');
  t.check(chosen.list.value === 'investigating' && chosen.field.hidden,
    '4. a chosen reason is chosen again');
  const typed = drawnWith('Say "no" <now>');
  t.check(typed.list.value === 'other' && !typed.field.hidden &&
    typed.field.value === 'Say &quot;no&quot; &lt;now&gt;',
  '4. a typed one is in the box again, escaped', typed.field.value);
  const elsewhere = drawnWith('It was stolen.');
  t.check(elsewhere.list.value === 'other' && !elsewhere.field.hidden,
    '4. a reason of another kind of act is not lost');
  const page = drawn(ReasonField.control('hold', T, { max: 1024 }));
  ReasonField.wire(page.doc);
  page.field.value = 'It is being investigated.';
  ReasonField.names(page.doc);
  t.check(page.list.value === 'investigating' && page.field.hidden,
    '4. a form filled again by the page has its choice again');
  page.field.value = 'something else';
  ReasonField.names(page.doc);
  t.check(page.list.value === 'other' && !page.field.hidden,
    '4. or its text');
  page.list.value = 'other';
  page.field.value = '';
  ReasonField.names(page.doc);
  t.check(page.list.value === 'other' && !page.field.hidden,
    '4. and an open empty box stays open');
  log.debug('Leaving again().');
}

// 6. Both applications have the control's rules, or a list is as wide as its
// longest reason. What they do is `protocol/sts_reason_control.js`'s.
function styled(t) {
  log.debug('Entering styled().');
  t.check(/^<span class="reason-field"><select [^]*<\/span>$/.test(
    ReasonField.control('hold', translator('en'), { max: 9 })),
  '6. the list and its box are one element');
  t.check(PortalKit.STYLE.indexOf(ReasonField.CSS) >= 0,
    '6. the portal has its rules');
  t.check(/ReasonField\.CSS/.test(source('admin-ui/admin')),
    '6. and so has the console');
  log.debug('Leaving styled().');
}

// 7. An instant is drawn as a reader reads it, and no agent page draws the
// text the API answers. The portal's Supervision page is not among them yet.
function times(t) {
  log.debug('Entering times().');
  const AT = '2026-12-25T03:50:27.220Z';
  t.equal(ConsoleKit.instantText(AT), '2026-12-25 03:50:27Z',
          '7. a text, on the console');
  t.equal(ConsoleKit.instantText(Date.parse(AT)), '2026-12-25 03:50:27Z',
          '7. and milliseconds');
  t.equal(ConsoleKit.instantText(''), '—', '7. none is a dash');
  t.equal(ConsoleKit.instantText('soon'), 'soon', '7. no instant is kept');
  t.check(!/T03:50/.test(PortalKit.instantText(AT, translator('de'))) &&
    /2026/.test(PortalKit.instantText(AT, translator('de'))),
  '7. the portal has it in the reader\'s language');
  const raw = /(esc|String)\((String\()?\w+(\.\w+)*\.(at|\w+At|due|notBefore)\b/;
  const pages = ['admin-ui', 'portal'].reduce(function (all, dir) {
    return all.concat(fs.readdirSync(path.join(ROOT, dir))
      .filter((name) => /^web_agent\w*\.(ts|js)$/.test(name) &&
        !/^web_agent_supervision\./.test(name))
      .map((name) => dir + '/' + name.replace(/\.\w+$/, '')));
  }, ['admin-ui/web_approvals']);
  t.check(pages.length >= 15, '7. the agent pages are read', pages.length);
  pages.forEach(function (page) {
    const found = raw.exec(source(page));
    t.check(!found, '7. ' + page + ' draws no raw time',
            found && found[0]);
  });
  log.debug('Leaving times().');
}

module.exports = {
  name: 'web_reason_field',
  describe: 'The reason for an act is chosen from a list, stored in English ' +
    'and shown in the reader\'s language (#3322)',
  run: async function (t) {
    log.debug('Entering run().');
    tables(t);
    stored(t);
    other(t);
    again(t);
    several(t);
    styled(t);
    times(t);
    log.debug('Leaving run().');
  }
};
