// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: setting_entries.js
//
// ===========================================================================
// THE SETTINGS THAT ARE LISTS, ON THE CONSOLE (#3256).
//
//   1. every row that declares `entries` declares them whole, and its value
//      is drawn as one line per entry and folded back to the same text;
//   2. an entry the editor cannot read is drawn as it is stored and kept;
//   3. the fold refuses what the text could not carry, by the entry's number,
//      and a refused save changes nothing (STS-ADMIN-1141);
//   4. a repeated key is drawn and stored as it is, and the entry the page
//      calls idle is the one the setting's reader passes over;
//   5. every unordered closed set is drawn as check boxes: a save without a
//      change keeps the text, a value outside the set is shown and kept, and
//      a second spelling is offered only where it is stored;
//   6. a form without the marker leaves the setting alone, and one with the
//      marker and nothing else empties it;
//   7. the names suggested for risk.signalFactors are the engine's signals;
//   8. the page sends the settings that were changed and no other;
//   9. /admin/config has a tab for each of its groups, the box that finds a
//      setting, and still answers to the address its one tab had.
//
// The settings are reset in a `finally`: they are process-wide.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const consolePage = require('./tools/console_page')
  .consolePage(require('path').join(__dirname, '..'));
const HttpStatus = require('../common/http_status');
const WebForms = require('../admin-ui/web_forms');
const adminApi = require('../mgmt-api/admin_api');
const kit = require('../admin-ui/web_kit');
const ConfigPage = require('../admin-ui/web_config');
const SettingChanges = require('../admin-ui/web_setting_changes');
const SettingEntries = require('../admin-ui/web_setting_entries');
const SettingsForms = require('../admin-ui/web_settings');
const WebAnswers = require('../admin-ui/web_answers');
const RiskEngine = require('../risk/risk_engine');
const spiffeAuth = require('../spiffe/spiffe_auth');

const log = require('bunyan').createLogger({
  name: 'setting_entries',
  level: process.env.LOG_LEVEL || 'info' });

const T = kit.context().t;

function described(key) {
  log.debug("Entering described().");
  const row = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0];
  log.debug("Leaving described().");
  return config.describe(row);
}

// What a browser would post for a drawn control: its enabled, named fields.
function fieldsOf(html) {
  log.debug("Entering fieldsOf().");
  const text = function (one) {
    return one.replace(/&quot;/g, '"').replace(/&#39;/g, "'")
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  };
  const out = {};
  const re = /<input\b([^>]*)>|<select\b([^>]*)>(.*?)<\/select>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attributes = m[1] || m[2];
    const name = /\bname="([^"]*)"/.exec(attributes);
    if (!name || /\sdisabled/.test(attributes) ||
        (/type="checkbox"/.test(attributes) && !/ checked/.test(attributes))) {
      continue;
    }
    const value = m[2]
      ? /<option value="([^"]*)" selected>/.exec(m[3]) ||
        /<option value="([^"]*)"/.exec(m[3])
      : /\bvalue="([^"]*)"/.exec(attributes);
    out[text(name[1])] = text(value ? value[1] : '');
  }
  log.debug("Leaving fieldsOf().");
  return out;
}

// Draws a text and folds the fields it posts: `{ text, refusal, html }`.
// What a key's search holds (#3524) is not posted, as the runtime does not
// post it (`WebAnswers.withoutSearch()`).
function round(setting, text) {
  log.debug("Entering round().");
  const now = Object.assign({}, setting, { text: text, editable: true });
  const html = SettingsForms.row(now, '/admin/config', {}, T);
  const body = WebAnswers.withoutSearch(fieldsOf(html));
  const refusal = SettingEntries.fold(body, function () {
    return now;
  });
  log.debug("Leaving round().");
  return { text: body[setting.key], refusal: refusal, html: html,
           left: Object.keys(body) };
}

async function post(fields) {
  log.debug("Entering post().");
  const operation = WebForms.resolve(
    WebForms.table(adminApi.operationSummaries()), '/admin/config',
    'set-many');
  const answer = await consolePage.act(operation,
    Object.assign({ action: 'set-many' }, fields));
  log.debug("Leaving post(). " + answer.status);
  return answer;
}

// For each list of pairs, a value it holds in use and one with an entry no
// editor reads.
const SAMPLES = {
  'risk.signalFactors': ['tor-exit=8,new-device=1.5',
                         'federation:partner=2,new-device=high'],
  'oauth2.clientSecretAutoRotate': ['app-one,app-two=vault/app-two',
                                    '=vault/none'],
  'spiffe.dockerSigstoreAllowedIdentities': [
    'https://issuer.example=^https://ci.example/a=b$', 'no-sign'],
  'cells.permittedTransfers': ['eu>us,*>ch', 'eu'],
  'agents.operationClasses': ['payroll.read=read,payroll.pay=consequential',
                              'payroll.pay=harmless'],
  'spiffe.brokers': ['spiffe://a.example/one=pid,k8s spiffe://a.example/two=*',
                     'spiffe://a.example/one=PID']
};

function pairsChecks(t, all) {
  log.debug("Entering pairsChecks().");
  const pairs = all.filter(SettingEntries.isPairs);
  t.equal(pairs.filter(function (one) {
    return !SAMPLES[one.key];
  }).map(function (one) {
    return one.key;
  }).join(), '', '1. every row that declares entries has a sample here');
  pairs.forEach(function (one) {
    const decl = one.entries;
    t.check([',', ' '].indexOf(decl.separator) >= 0 && !!decl.sign &&
            ['first', 'last', 'all'].indexOf(decl.repeated) >= 0 &&
            !!decl.key.label && !!decl.value.label &&
            ['text', 'number', 'choice', 'flags'].indexOf(
              decl.value.kind) >= 0 &&
            (['choice', 'flags'].indexOf(decl.value.kind) < 0 ||
             decl.value.values.length > 0),
            '1. ' + one.key + ' declares its entries whole',
            JSON.stringify(decl));
    (SAMPLES[one.key] || []).concat('').forEach(function (text, n) {
      const back = round(one, text);
      t.check(back.text === text && back.refusal === '' &&
              back.left.length === 1,
              '1. ' + one.key + ': "' + text + '" comes back as it was',
              JSON.stringify([back.text, back.refusal, back.left]));
      t.check((back.html.indexOf('.raw"') >= 0) === (n === 1),
              '2. ' + one.key + ': only an entry that cannot be read is ' +
              'drawn as it is stored: "' + text + '"');
      t.check(back.html.indexOf('type="text" name="' + one.key + '"') < 0,
              '1. ' + one.key + ' has no text box for the whole list');
    });
  });
  log.debug("Leaving pairsChecks().");
}

function foldRefusals(t) {
  log.debug("Entering foldRefusals().");
  const refusal = function (key, first, second) {
    const setting = described(key);
    const flags = setting.entries.value.kind === 'flags';
    const body = {};
    body[key + '.entries'] = '1';
    body[key + '.entry.4.key'] = 'spare';
    body[key + (flags ? '.entry.4.flag.pid' : '.entry.4.value')] = '1';
    body[key + '.entry.9.key'] = first;
    body[key + (flags ? '.entry.9.flag.pid' : '.entry.9.value')] = second;
    return SettingEntries.fold(body, function () {
      return setting;
    });
  };
  const factors = 'risk.signalFactors';
  [[factors, 'a,b', '1', /entry 2: Signal may not contain ","/],
   [factors, 'a', '1,2', /entry 2: Factor may not contain ","/],
   [factors, 'a=b', '1', /entry 2: Signal may not contain "="/],
   [factors, '', '1', /entry 2: Signal is empty/],
   [factors, 'a', '', /entry 2: Factor is empty/],
   // The reader would drop what follows a second ">".
   ['cells.permittedTransfers', 'eu', 'us>ch', /may not contain ">"/],
   ['spiffe.brokers', 'spiffe://a.example/one two', '1',
    /SPIFFE ID may not contain a space/],
   ['spiffe.dockerSigstoreAllowedIdentities', 'a', 'b=c', /^$/]
  ].forEach(function (one) {
    const said = refusal(one[0], one[1], one[2]);
    t.check(one[3].test(said), '3. ' + one[0] + ', "' + one[1] + '" with "' +
            one[2] + '": ' + (said ? 'refused' : 'taken'), said);
  });
  log.debug("Leaving foldRefusals().");
}

async function saves(t) {
  log.debug("Entering saves().");
  const KEY = 'risk.signalFactors';
  const OTHER = 'risk.uploadSweepS';
  try {
    config.setOverride(KEY, 'new-device=3');
    const refused = await post({ 'risk.signalFactors.entries': '1',
      'risk.signalFactors.entry.1.key': 'new-device,tor-exit',
      'risk.signalFactors.entry.1.value': '2' });
    const said = JSON.stringify(refused.json);
    t.check(refused.status >= HttpStatus.BAD_REQUEST &&
            said.indexOf('entry 1') >= 0 &&
            said.indexOf('STS-ADMIN') < 0 &&
            config.text(KEY) === 'new-device=3',
            '3. a refused save says which entry, and changes nothing', said);
    const saved = await post({ 'risk.signalFactors.entries': '1',
      'risk.signalFactors.entry.7.key': 'tor-exit',
      'risk.signalFactors.entry.7.value': '8',
      'risk.signalFactors.entry.2.key': 'new-device',
      'risk.signalFactors.entry.2.value': '1.5',
      'risk.signalFactors.entry.11.key': '',
      'risk.signalFactors.entry.11.value': '' });
    t.equal(config.text(KEY), 'new-device=1.5,tor-exit=8',
            '3. a save is stored in the order of the lines, a blank one ' +
            'passed over (' + saved.status + ')');
    await post({ [OTHER]: config.text(OTHER) });
    t.equal(config.text(KEY), 'new-device=1.5,tor-exit=8',
            '6. a form without the marker leaves the list alone');
    await post({ 'risk.signalFactors.entries': '1' });
    t.equal(config.text(KEY), '',
            '6. the marker and no line is an empty list');
  } finally {
    config.clearOverride(KEY);
    config.clearOverride(OTHER);
  }
  log.debug("Leaving saves().");
}

// TWO SETTINGS JUDGED TOGETHER, when the page sends only what was changed:
// `enterprise` is legal beside a list of RP IDs and not without one.
async function pairs(t) {
  log.debug("Entering pairs().");
  const HOW = 'webauthn.attestation';
  const WHERE = 'webauthn.attestationEnterpriseRpIds';
  try {
    const alone = await post({ [HOW]: 'enterprise' });
    t.check(alone.status >= HttpStatus.BAD_REQUEST &&
            config.text(HOW) !== 'enterprise',
    '6. one of a pair, refused beside the other\'s value in force',
    String(alone.status));
    const both = await post({ [HOW]: 'enterprise', [WHERE]: 'localhost' });
    t.check(both.status === HttpStatus.OK &&
            config.text(HOW) === 'enterprise' &&
            config.text(WHERE) === 'localhost',
    '6. both changed, both sent, and each judged by the other\'s new value',
    JSON.stringify(both.json).slice(0, 300));
    config.clearOverride(HOW);
    const second = await post({ [HOW]: 'enterprise' });
    t.check(second.status === HttpStatus.OK &&
            config.text(HOW) === 'enterprise',
    '6. one sent alone is judged by what the other already is',
    JSON.stringify(second.json).slice(0, 300));
    const emptied = await post({ [WHERE]: '' });
    t.check(emptied.status >= HttpStatus.BAD_REQUEST &&
            config.text(WHERE) === 'localhost',
    '6. and the other cannot be emptied under it', String(emptied.status));
  } finally {
    config.clearOverride(HOW);
    config.clearOverride(WHERE);
  }
  log.debug("Leaving pairs().");
}

function repeats(t) {
  log.debug("Entering repeats().");
  const idle = function (key, text) {
    const decl = described(key).entries;
    return SettingEntries.withoutEffect(
      SettingEntries.split(text, decl.separator).map(function (one) {
        return SettingEntries.read(one, decl);
      }), decl).join();
  };
  t.equal(idle('risk.signalFactors', 'a=1,b=2,a=3'), 'true,false,false',
          '4. risk.signalFactors: the earlier one is idle');
  t.equal(idle('spiffe.brokers', 'x=pid y=* x=k8s'), 'false,false,true',
          '4. spiffe.brokers: the later one is idle');
  t.equal(idle('cells.permittedTransfers', 'eu>us,eu>ch'), 'false,false',
          '4. cells.permittedTransfers: both count');
  t.equal(round(described('risk.signalFactors'),
                'new-device=1,new-device=3').text,
          'new-device=1,new-device=3', '4. both are stored as they were');
  try {
    config.setOverride('risk.signalFactors', 'new-device=2,new-device=3');
    t.equal(RiskEngine.factors().set['new-device'], 3,
            '4. the risk engine reads the later one');
    config.setOverride('spiffe.brokers',
      'spiffe://a.example/one=pid spiffe://a.example/one=k8s');
    const broker = spiffeAuth.brokerOf({ authenticated: true,
      spiffeId: 'spiffe://a.example/one' });
    t.equal(broker.broker && broker.broker.types.join(), 'pid',
            '4. the broker API reads the first one');
  } finally {
    config.clearOverride('risk.signalFactors');
    config.clearOverride('spiffe.brokers');
  }
  log.debug("Leaving repeats().");
}

function boxesChecks(t, all) {
  log.debug("Entering boxesChecks().");
  const boxes = all.filter(SettingEntries.isBoxes);
  t.check(boxes.length >= 15, '5. there are such settings', boxes.length);
  boxes.forEach(function (one) {
    const reversed = one.csvValues.filter(function (value) {
      return (one.csvAliases || []).indexOf(value) < 0;
    }).reverse().slice(0, 3).join(',');
    [reversed, 'outside-the-set,' + reversed, ''].forEach(function (text) {
      const back = round(one, text);
      t.check(back.text === text && back.left.length === 1,
              '5. ' + one.key + ': "' + text + '" comes back as it was',
              JSON.stringify([back.text, back.left]));
    });
  });
  const delivery = described('ssf.deliveryMethods');
  t.check(round(delivery, '').html.indexOf('.box.push"') < 0 &&
          round(delivery, 'push').html.indexOf('.box.push"') >= 0 &&
          round(delivery, 'push').text === 'push',
          '5. a second spelling is drawn only where it is stored');
  t.check(/not one of the known values/.test(round(delivery, 'other').html),
          '5. a value outside the set says so');
  const added = fieldsOf(round(delivery, 'urn:ietf:rfc:8936').html);
  added['ssf.deliveryMethods.box.urn:ietf:rfc:8935'] = '1';
  SettingEntries.fold(added, function () {
    return delivery;
  });
  t.equal(added['ssf.deliveryMethods'],
          'urn:ietf:rfc:8936,urn:ietf:rfc:8935',
          '5. a box ticked now comes after what was held');
  log.debug("Leaving boxesChecks().");
}

function changes(t) {
  log.debug("Entering changes().");
  const data = function (fields) {
    return { forEach: function (fn) {
      Object.keys(fields).forEach(function (name) {
        fn(fields[name], name);
      });
    } };
  };
  const names = ['action', 'a.b', 'c.d', 'c.d.entries', 'c.d.entry.1.key',
                 'e.f.pick.x', 'e.f.ordered', 'g.h.box.y'];
  t.equal(names.map(function (one) {
    return SettingChanges.keyOf(one, names);
  }).join(), 'action,a.b,c.d,c.d,c.d,e.f,e.f,g.h.box.y',
          '8. a list\'s fields belong to its setting, where its marker is');
  // The form and its two rows, as far as the comparison reads them.
  const form = { querySelectorAll: function () {
    return ['a.b', 'c.d'].map(function (key) {
      return { getAttribute: function () {
        return key;
      }, closest: function () {
        return form;
      } };
    });
  } };
  const first = { action: 'set-many', 'a.b': '1', 'c.d.entries': '1',
                  'c.d.entry.1.key': 'x', 'c.d.entry.1.value': '2' };
  SettingChanges.note(form, function () {
    return data(first);
  });
  t.equal(SettingChanges.changed(form, data(first)).join(), '',
          '8. nothing typed is nothing changed');
  t.equal(SettingChanges.changed(form, data(Object.assign({}, first,
    { 'c.d.entry.2.key': '', 'c.d.entry.2.value': '' }))).join(), '',
  '8. a line added and left blank is no change');
  const now = Object.assign({}, first, { 'c.d.entry.1.value': '3' });
  const changed = SettingChanges.changed(form, data(now));
  t.equal(changed.join(), 'c.d', '8. a changed half changes its setting');
  SettingChanges.drop(form, now, changed);
  t.equal(Object.keys(now).join(),
          'action,c.d.entries,c.d.entry.1.key,c.d.entry.1.value',
          '8. the other setting is not sent');
  log.debug("Leaving changes().");
}

// A realm's own value has a Reset in the realm; the process's has none there.
function theReset(t) {
  log.debug("Entering theReset().");
  const row = config.describe(config.SETTINGS.filter(function (one) {
    return one.key === 'risk.signalFactors';
  })[0]);
  const drawn = function (more, inRealm) {
    return SettingsForms.row(Object.assign({}, row, more), '/admin/risk',
      { inRealm: inRealm, persistsRealms: true }, T);
  };
  const button = '/admin/config?reset=risk.signalFactors';
  const own = drawn({ source: 'realm', overridden: false }, true);
  t.check(own.indexOf(button) >= 0 && own.indexOf('derived from') < 0 &&
          own.indexOf('set here') >= 0,
          '10. a value the realm set says so, and has a Reset in the realm');
  t.check(drawn({ source: 'override', overridden: true }, true)
    .indexOf(button) < 0,
          '10. a value the process was given has none in a realm');
  t.check(drawn({ source: 'override', overridden: true }, false)
    .indexOf(button) >= 0 &&
          drawn({ source: 'default', overridden: false }, false)
            .indexOf(button) < 0,
          '10. in the default realm it has one, and an unset one has none');
  const form = SettingsForms.section({ group: 'Risk', settings: [
    Object.assign({}, row, { source: 'realm' })] }, '/admin/risk',
  { inRealm: true }, T);
  t.check(form.indexOf('class="default-submit"') > 0 &&
          form.indexOf('default-submit') < form.indexOf('formaction='),
          '10. Enter in a box presses Save, and not a Reset');
  log.debug("Leaving theReset().");
}

// What a section's Reset is answered with fits the model of the operation
// its form posts to.
async function theResetsAnswer(t) {
  log.debug("Entering theResetsAnswer().");
  config.setOverride('risk.signalFactors', 'tor-exit=8');
  const answer = await post({ reset: 'risk.signalFactors' });
  t.equal(Object.keys(answer.json).sort().join(),
          'applied,changed,message,ok,settings',
          '10. the Reset of a section answers as set-many does');
  t.equal(answer.json.changed.join() + ' ' +
          config.value('risk.signalFactors').join(), 'risk.signalFactors ',
          '10. and the setting is back');
  log.debug("Leaving theResetsAnswer().");
}

// The Configuration page's own count, in a realm and outside one.
async function theCount(t) {
  log.debug("Entering theCount().");
  const json = (await consolePage.draw('/admin/config', {})).json;
  const drawn = function (inRealm, own) {
    const settings = Object.assign({}, json.settings, { context:
      Object.assign({}, json.settings.context, { inRealm: inRealm }) });
    return ConfigPage.body(kit.context(), Object.assign({}, json,
      { settings: settings, realmSettings: own,
        overridden: ['risk.signalFactors'] }));
  };
  const all = 'value="reset-all"';
  const two = drawn(true, ['krb5.enabled', 'spiffe.enabled']);
  t.check(two.indexOf('This realm has 2 setting(s) of its own') >= 0 &&
          two.indexOf('krb5.enabled') >= 0 && two.indexOf(all) < 0 &&
          two.indexOf('No runtime overrides are in force') < 0,
          '10. in a realm the page counts what the realm set, and has no ' +
          'Reset all');
  const none = drawn(true, []);
  t.check(none.indexOf('This realm has set no setting itself') >= 0 &&
          none.indexOf(all) < 0, '10. and says so where it set nothing');
  t.check(drawn(false, []).indexOf(all) >= 0,
          '10. the default realm keeps Reset all');
  log.debug("Leaving theCount().");
}

async function configPage(t) {
  log.debug("Entering configPage().");
  const page = await consolePage.draw('/admin/config', {});
  const html = page.html;
  const groups = page.json.settings.groups.map(function (group) {
    return SettingsForms.tabOf(group.group);
  });
  t.check(groups.length > 1 && groups.every(function (tab) {
    return html.indexOf('id="config-tab-' + tab + '"') >= 0;
  }), '9. every group of the page has a tab', groups.join());
  t.equal(html.split('id="config-tab-settings"').length, 2,
          '9. the address of the one Settings tab is still there, once');
  t.check(html.indexOf('id="config-find"') >= 0 &&
          html.indexOf('id="config-find"') < html.indexOf('class="tabbar"'),
          '9. the box that finds a setting is above the tabs');
  const found = ConfigPage.matches(page.json, 'signalFactors RISK');
  t.check(found.length > 0 && found[0].key === 'risk.signalFactors' &&
          /^\/admin\/.+#cfg-risk-signalFactors$/.test(found[0].href),
          '9. it finds a setting of another page, and where that is drawn',
          JSON.stringify(found.slice(0, 2)));
  t.equal(ConfigPage.matches(page.json, '  ').length, 0,
          '9. nothing typed finds nothing');
  log.debug("Leaving configPage().");
}

async function runBody(t) {
  log.debug("Entering runBody().");
  const all = config.SETTINGS.map(function (row) {
    return config.describe(row);
  });
  t.log.info('=== 1, 2. every list of pairs ===');
  pairsChecks(t, all);
  t.log.info('=== 3, 6. what the fold refuses, and what a save does ===');
  foldRefusals(t);
  await saves(t);
  await pairs(t);
  t.log.info('=== 4. a repeated key ===');
  repeats(t);
  t.log.info('=== 5. the unordered closed sets ===');
  boxesChecks(t, all);
  t.log.info('=== 7. the names suggested ===');
  t.equal(described('risk.signalFactors').entries.key.suggestions.slice()
    .sort().join(), Object.keys(RiskEngine.SIGNALS).sort().join(),
  '7. risk.signalFactors suggests the engine\'s signals');
  t.log.info('=== 8. only what was changed is sent ===');
  changes(t);
  t.log.info('=== 9. the Configuration page ===');
  await configPage(t);
  t.log.info('=== 10. the Reset of a value set in a realm ===');
  theReset(t);
  await theResetsAnswer(t);
  await theCount(t);
  log.debug("Leaving runBody().");
}

module.exports = {
  name: 'setting_entries',
  describe: 'the settings that are lists: rows of pairs, check boxes, their ' +
            'fold, and the tabs of /admin/config',
  run: runBody
};
