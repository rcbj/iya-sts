// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_notices.js
//
// ===========================================================================
// WHAT PEOPLE ARE TOLD ABOUT AGENTS (#3028, section 14), over the real
// directory, administrators' roster, mail outbox, audit log and portal
// operation, in a realm of its own.
//
// 1. `record()` keeps a notice for a person of the realm, by any of their
//    names, and refuses nobody, a group's name and a kind with no sentence.
// 2. The person reads their own on /account-api, the newest first, twenty to
//    a page, in their language. Nobody else reads them, nor another realm.
// 3. Bounded: the newest PERSON_CAP of one person; none past its retention,
//    whether or not the sweep has run.
// 4. `announce()` tells the person and EVERY administrator, once each, by
//    notice and by mail, up to a bound that it says it reached.
// 5. A store, a roster or a mail channel that fails is audited with its code
//    and nothing is thrown.
// 6. A deleted person's notices go with them.
//
// Two nodes reading one row is `tests/agent_hosts_nodes.js`'s.
// ===========================================================================

delete process.env.CONFIG_FILE;

const assert = require('assert');
const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const rbac = require('../admin-ui/admin_rbac');
const audit = require('../common/audit');
const errorCodes = require('../common/error_codes');
const i18n = require('../common/i18n');
const mail = require('../common/mail');
const notices = require('../common/agent_notices');
const realms = require('../common/realms');
const portal = require('../portal/portal_agent_notices');

const log = require('bunyan').createLogger({ name: 'agent_notices',
  level: process.env.LOG_LEVEL || 'info' });

const Notices = notices.constructor;
const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const REALM = 'ntc' + STAMP;
const VALUES = { user: 'nan', actor: 'root', host: 'Gateway' };

function personOf(name) {
  log.debug('Entering personOf(). ' + name);
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'No', sn: 'Tice', mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  assert.ok(made && made.dn, JSON.stringify(made));
  return made.dn;
}

// The operation as the account API calls it, for a signed-in person.
function readBy(username, page, locale) {
  log.debug('Entering readBy(). ' + username);
  let body = null;
  const row = portal.accountOperations({ BASE: '/account-api',
    PORTAL: '/portal',
    translatorFor: function () {
      return i18n.translator([locale || 'en']);
    },
    json: function (res, status, answer) {
      body = answer;
      return answer;
    } })[0];
  row.handler({}, {}, { username: username }, { query: { page: page } });
  log.debug('Leaving readBy().');
  return body;
}

function record(person, ref, kind) {
  log.debug('Entering record().');
  log.debug('Leaving record().');
  return notices.record({ person: person, kind: kind || 'hold-placed',
    ref: ref, values: VALUES });
}

function failures(ref) {
  log.debug('Entering failures().');
  log.debug('Leaving failures().');
  return audit.list().filter(function (row) {
    return row.action === 'agent.notice.failed' && row.target === ref;
  });
}

function mailedTo(template) {
  log.debug('Entering mailedTo().');
  log.debug('Leaving mailedTo().');
  return mail.list().filter(function (row) {
    return row.template === template;
  }).map(function (row) {
    return row.username;
  }).sort();
}

function recorded(t, who) {
  log.debug('Entering recorded().');
  t.log.info('=== 1. record() ===');
  const byName = record('nan', 'ref-1');
  const byDn = record(who.nan.toUpperCase(), 'ref-2');
  t.check(byName.ok && byDn.ok && notices.list('nan').length === 2 &&
    notices.list(who.nan).length === 2,
  '1. a username and a DN are one person', JSON.stringify([byName, byDn]));
  [['nobody-' + STAMP, 'STS-AGENT-0460', 'hold-placed'],
    ['', 'STS-AGENT-0460', 'hold-placed'],
    ['admin-write', 'STS-AGENT-0460', 'hold-placed'],
    ['nan', 'STS-AGENT-0461', 'made-up'],
    ['nan', 'STS-AGENT-0461', 'constructor']].forEach(function (row) {
    const refused = record(row[0], 'no', row[2]);
    t.check(refused.ok === false && errorCodes.codeOf(refused) === row[1] &&
      JSON.stringify(refused).indexOf('STS-') < 0,
    '1. "' + row[0].slice(0, 12) + '", ' + row[2] + ' is refused with ' +
      row[1], JSON.stringify(refused));
  });
  t.check(notices.list('nan').length === 2, '1. and kept nothing');
  log.debug('Leaving recorded().');
}

function readByPerson(t) {
  log.debug('Entering readByPerson().');
  t.log.info('=== 2. the person reads them ===');
  for (let i = 3; i <= 25; i += 1) {
    record('nan', 'ref-' + i, i === 25 ? 'hold-restored' : 'hold-placed');
  }
  const first = readBy('nan', '1');
  const second = readBy('nan', '2');
  const past = readBy('nan', '99');
  t.check(first.kind === 'notices' && first.rows.length === 20 &&
    first.paging.total === 25 && first.paging.pages === 2 &&
    second.rows.length === 5 && past.paging.page === 2,
  '2. twenty to a page', JSON.stringify(first.paging));
  const refs = first.rows.concat(second.rows).map(function (row) {
    return row.ref;
  });
  t.check(new Set(refs).size === 25, '2. each once');
  const placed = first.rows.concat(second.rows).find(function (row) {
    return row.ref === 'ref-3';
  });
  t.check(placed.kind === 'hold-placed' && placed.summary ===
    'root placed a restriction hold for nan on the agent host Gateway. ' +
    'Agents acting for nan are stopped there.',
  '2. it says who did what, for whom and where', placed.summary);
  t.check(readBy('nob', '1').rows.length === 0 &&
    readBy('', '1').rows.length === 0,
  '2. another person, and nobody, read none');
  log.debug('Leaving readByPerson().');
}

function bounded(t, who) {
  log.debug('Entering bounded().');
  t.log.info('=== 3. bounded ===');
  let now = Date.now();
  const mine = new Notices({ store: Notices.localStore(),
    now: function () {
      return now;
    } });
  for (let i = 0; i < Notices.PERSON_CAP + 5; i += 1) {
    now += 1;
    mine.record({ person: 'nan', kind: 'hold-placed', ref: 'n' + i });
  }
  mine.record({ person: who.nob, kind: 'hold-placed', ref: 'b' });
  const kept = mine.list('nan');
  t.check(kept.length === Notices.PERSON_CAP &&
    kept[0].ref === 'n' + (Notices.PERSON_CAP + 4) &&
    kept[kept.length - 1].ref === 'n5',
  '3. a person keeps the newest, listed newest first',
  kept.length + ' ' + kept[0].ref);
  t.check(mine.list('nob').length === 1, '3. and displaces nobody else\'s');
  now += Notices.RETAIN_MS;
  t.check(mine.list('nan').length === 0,
    '3. past its retention a notice is not read, before any sweep');
  t.check(mine.sweep() === Notices.PERSON_CAP + 1 && mine.sweep() === 0,
    '3. and the sweep removes it');
  log.debug('Leaving bounded().');
}

function announced(t) {
  log.debug('Entering announced().');
  t.log.info('=== 4. announce() ===');
  const told = notices.announce({ person: 'nob', kind: 'hold-restored',
    ref: 'act-1', values: Object.assign({}, VALUES, { user: 'nob' }) });
  const holders = ['nob', 'nad', 'nab', 'nan'].map(function (name) {
    return notices.list(name).filter(function (row) {
      return row.ref === 'act-1';
    }).length;
  });
  t.check(told.told === 3 && told.mailed === 3 &&
    JSON.stringify(holders) === '[1,1,1,0]',
  '4. the person and both administrators, and nobody else',
  JSON.stringify([told, holders]));
  t.check(JSON.stringify(mailedTo('agent-hold-restored')) ===
    '["nab","nad","nob"]', '4. each is mailed',
  JSON.stringify(mailedTo('agent-hold-restored')));
  t.check(failures('act-1').length === 0, '4. nothing failed');
  const mine = Notices.defaultDeps().administrators().sort().join();
  t.check(mine === 'nab,nad',
    '4. the administrators are this realm\'s, not the default\'s', mine);
  notices.announce({ person: 'nad', kind: 'hold-placed', ref: 'act-2',
    values: VALUES });
  t.check(notices.list('nad').filter(function (row) {
    return row.ref === 'act-2';
  }).length === 1 && mailedTo('agent-hold-placed').join() === 'nab,nad',
  '4. an administrator who is the person is told once',
  mailedTo('agent-hold-placed').join());
  const crowd = [];
  for (let i = 0; i < Notices.ADMINISTRATOR_CAP + 7; i += 1) {
    crowd.push('crowd-' + i);
  }
  const wide = new Notices({ store: Notices.localStore(),
    administrators: function () {
      return crowd;
    },
    person: function (name) {
      return 'uid=' + name + ',ou=users,dc=x';
    },
    mail: function () {
      return { send: function () {
        return { ok: true };
      } };
    } }).announce({ person: 'nob', kind: 'hold-placed', ref: 'act-3' });
  t.check(wide.told === Notices.ADMINISTRATOR_CAP + 1 &&
    failures('act-3').length === 1 &&
    failures('act-3')[0].errorCode === 'STS-AGENT-0465',
  '4. more administrators than the bound are not all told, and it says so',
  JSON.stringify([wide, failures('act-3')]));
  log.debug('Leaving announced().');
}

function failed(t) {
  log.debug('Entering failed().');
  t.log.info('=== 5. what fails is recorded ===');
  const broken = function () {
    throw new Error('it is down');
  };
  const store = Notices.localStore();
  store.put = broken;
  [['act-4', { mail: broken }, 'STS-AGENT-0463', 3, 0],
    ['act-5', { store: store }, 'STS-AGENT-0462', 0, 3],
    ['act-6', { administrators: broken }, 'STS-AGENT-0464', 1, 1],
    ['act-7', { administrators: function () {
      return [];
    } }, 'STS-AGENT-0464', 1, 1]].forEach(function (row) {
    let out = null;
    let threw = '';
    try {
      out = new Notices(row[1]).announce({ person: 'nob',
        kind: 'hold-placed', ref: row[0], values: VALUES });
    } catch (e) {
      threw = String((e && e.message) || e);
      log.debug('Caught in failed(): ' + threw);
    }
    const rows = failures(row[0]);
    t.check(!threw && out && out.told === row[3] && out.mailed === row[4] &&
      rows.length === 1 && rows[0].errorCode === row[2] &&
      rows[0].actor === 'root' && rows[0].outcome === 'error',
    '5. ' + row[0] + ' is one audit row with ' + row[2] +
      ', and the rest are told', JSON.stringify([threw, out, rows]));
  });
  log.debug('Leaving failed().');
}

function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: REALM, domain: REALM + '.example.net',
    name: 'notices (#3028)' });
  t.check(made.ok !== false, 'fixture: a realm', JSON.stringify(made));
  realms.run(REALM, function () {
    const who = {};
    ['nan', 'nob', 'nad', 'nab'].forEach(function (name) {
      who[name] = personOf(name);
    });
    ['nad', 'nab'].forEach(function (name) {
      const granted = rbac.grant(name, 'write', { via: 'agent_notices.js',
        realm: REALM });
      t.check(granted.ok === true, 'fixture: ' + name +
        ' is an administrator', JSON.stringify(granted));
    });
    recorded(t, who);
    readByPerson(t);
    bounded(t, who);
    announced(t);
    failed(t);
    t.log.info('=== 6. a deleted person ===');
    ldap.deletePerson(who.nan, { via: 'agent_notices.js' });
    personOf('nan');
    t.check(notices.list('nan').length === 0 &&
      notices.list('nob').length > 0,
    '6. somebody made again under the name reads none of theirs',
    String(notices.list('nan').length));
  });
  t.check(notices.list('nob').length === 0,
    '2. another realm\'s person of that name reads none');
  realms.remove(REALM);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_notices',
  describe: 'what a person and the administrators are told about an agent ' +
    'hold is kept, read in the portal, mailed and bounded, and a failure ' +
    'is recorded (#3028)',
  run: run
};
