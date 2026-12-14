// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/audit_session.js
//
// ---------------------------------------------------------------------------
// ONE SESSION'S AUDIT ROWS (#1332).
//
// The stable sid is recorded on a row made while a browser holds a
// sign-on session, whatever authn.multipleAccounts says. It lives in
// detail.sessionId. The cookie handle is never the value. A caller that
// already named a session keeps that name, and a detail that is already
// full is left alone. /admin/audit and GET /admin-api/audit share one
// filter, an exact match. The export names the same id, and the shared
// error page shows it beside the incident ID.
//
// The parent does not require common/audit_export. tests/run.js loads
// every test file in one process, and that module builds its instance
// when it is required. The export checks run in a child.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({ name: 'audit_session',
  level: process.env.LOG_LEVEL || 'info' });

function withSettings(config, pairs, fn) {
  log.debug("Entering withSettings().");
  const keys = Object.keys(pairs);
  try {
    keys.forEach(function (key) {
      config.setOverride(key, String(pairs[key]));
    });
    log.debug("Leaving withSettings().");
    return fn();
  } finally {
    keys.forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

function cookieRes() {
  log.debug("Entering cookieRes().");
  const lines = [];
  const res = {
    lines: lines,
    set: function (name, value) {
      log.debug("Entering set().");
      if (String(name).toLowerCase() === 'set-cookie') {
        lines.push(String(value));
      }
      log.debug("Leaving set().");
    }
  };
  log.debug("Leaving cookieRes().");
  return res;
}

function pairOf(lines) {
  log.debug("Entering pairOf().");
  const pair = String((lines && lines[0]) || '').split(';')[0];
  log.debug("Leaving pairOf().");
  return pair;
}

function signedIn(authn, username) {
  log.debug("Entering signedIn().");
  const res = cookieRes();
  const session = authn.startSession(res, username, ['pwd'], '1',
                                     'audit-session', {});
  const out = { session: session, pair: pairOf(res.lines),
                id: session && session.id };
  log.debug("Leaving signedIn().");
  return out;
}

function reqFor(pair, url) {
  log.debug("Entering reqFor().");
  const pathName = url || '/';
  const req = { method: 'GET', originalUrl: pathName, url: pathName,
                headers: { cookie: pair || '' }, query: {} };
  log.debug("Leaving reqFor().");
  return req;
}

function summaries(rows) {
  log.debug("Entering summaries().");
  const out = (rows || []).map(function (row) {
    return row.summary;
  });
  log.debug("Leaving summaries().");
  return out;
}

function exportChild() {
  log.debug("Entering exportChild().");
  const file = path.join(os.tmpdir(), 'audit-session-export-' +
                         process.pid + '.js');
  const lines = [
    "'use strict';",
    'delete process.env.CONFIG_FILE;',
    'const AE = require(' + JSON.stringify(path.join(ROOT,
      'common/audit_export')) + ');',
    'const names = new Set(["password", "secret", "token",',
    '  "authorization", "client_secret", "assertion",',
    '  "access_token", "refresh_token", "id_token"]);',
    'function one(detail) {',
    '  return AE.AuditExport.canonical({',
    '    seq: 7, origin: "o", at: 1700000000000,',
    '    category: "session", action: "session.start",',
    '    actor: "alice", outcome: "success",',
    '    summary: "started", address: "127.0.0.1",',
    '    detail: detail',
    '  }, { origin: "o", realm: "r", source: "test",',
    '       names: names });',
    '}',
    'const held = one({ sessionId: "sid-1", token: "sekret",',
    '                   note: "n" });',
    'const empty = one({ note: "n" });',
    'const named = one({ sessionId: "" });',
    'process.stdout.write(JSON.stringify({',
    '  session: held.session,',
    '  attrSid: held.attributes && held.attributes.sessionId,',
    '  token: held.attributes && held.attributes.token,',
    '  filled: AE.AuditExport.fillTemplate("{session}", held),',
    '  sd: AE.AuditExport.structuredData(held),',
    '  emptySession: empty.session,',
    '  emptySd: AE.AuditExport.structuredData(empty),',
    '  blank: named.session',
    '}));'
  ];
  fs.writeFileSync(file, lines.join('\n'));
  // The module's own lines are info, and they share this process's
  // stdout. fatal keeps the JSON the only line the parent parses.
  const env = Object.assign({}, process.env, {
    LOG_LEVEL: 'fatal',
    STS_LOG_LEVEL: 'fatal'
  });
  const child = childProcess.spawnSync(process.execPath, [file],
                                        { encoding: 'utf8', env: env });
  try {
    fs.unlinkSync(file);
  } catch (e) {
    log.debug("Caught in exportChild(): " + ((e && e.message) || e));
  }
  log.debug("Leaving exportChild().");
  return child;
}

function run(t) {
  log.debug("Entering run().");
  const audit = require('../common/audit');
  const adminViews = require('../admin-core/admin_views');
  const authn = require('../authn/authn');
  const config = require('../common/config');
  const ErrorPage = require('../common/error_page');
  const tag = 'audit-session-' + process.pid;

  function recordBoth(label, fn) {
    log.debug("Entering recordBoth().");
    ['off', 'on'].forEach(function (which) {
      withSettings(config, { 'authn.multipleAccounts': which === 'on' },
                   function () {
        fn(which, label + '-' + which);
      });
    });
    log.debug("Leaving recordBoth().");
  }

  t.log.info('=== the sid is recorded with the setting off and on ===');
  recordBoth('hold', function (which, marker) {
    const held = signedIn(authn, 'aud-' + which);
    t.check(!!held.id && held.pair.indexOf(held.id + '.') ===
            authn.SESSION_COOKIE.length + 1,
            which + ': the cookie names the stable sid',
            held.pair);
    const req = reqFor(held.pair, '/');
    t.equal(authn.auditActorSessionOf(req), held.id,
            which + ': auditActorSessionOf names the cookie\'s sid');
    const broken = reqFor(authn.SESSION_COOKIE + '=' + held.id +
                          '.not-the-handle', '/');
    t.equal(authn.auditActorSessionOf(broken), '',
            which + ': a handle that does not verify names no session');
    audit.withSource({ req: req }, function () {
      audit.audit({ action: 'protocol.call', summary: tag + ' ' + marker,
                    detail: { note: 'held' } });
    });
    const row = audit.list().filter(function (one) {
      return String(one.summary).indexOf(marker) >= 0;
    })[0];
    t.equal(row && row.detail && row.detail.sessionId, held.id,
            which + ': a non-HTTP row carries detail.sessionId');
    t.equal(row && row.detail && row.detail.note, 'held',
            which + ': and the caller\'s own detail stays');
  });

  t.log.info('=== a caller\'s session, a full detail, a sentence ===');
  const held = signedIn(authn, 'aud-rules');
  const req = reqFor(held.pair, '/');
  const supplied = { sessionId: 'ended-sid', note: 'kept' };
  audit.withSource({ req: req }, function () {
    audit.audit({ action: 'protocol.call',
                  summary: tag + ' supplied', detail: supplied });
  });
  t.equal(supplied.sessionId, 'ended-sid',
          'recording does not mutate the caller\'s detail');
  const suppliedRow = audit.list().filter(function (one) {
    return String(one.summary).indexOf(tag + ' supplied') >= 0;
  })[0];
  t.equal(suppliedRow && suppliedRow.detail.sessionId, 'ended-sid',
          'a caller-supplied sessionId is kept');

  const blank = { sessionId: '', note: 'blank' };
  audit.withSource({ req: req }, function () {
    audit.audit({ action: 'protocol.call', summary: tag + ' blank',
                  detail: blank });
  });
  const blankRow = audit.list().filter(function (one) {
    return String(one.summary).indexOf(tag + ' blank') >= 0;
  })[0];
  t.equal(blank.sessionId, '',
          'an empty sessionId on the caller\'s object stays empty');
  t.check(!blankRow || !blankRow.detail ||
          blankRow.detail.sessionId !== held.id,
          'an empty sessionId is not replaced by the ambient sid',
          JSON.stringify(blankRow && blankRow.detail));

  const full = {};
  for (let i = 0; i < 12; i += 1) {
    full['k' + i] = 'v' + i;
  }
  audit.withSource({ req: req }, function () {
    audit.audit({ action: 'protocol.call', summary: tag + ' full',
                  detail: full });
  });
  t.check(full.sessionId === undefined && Object.keys(full).length === 12,
          'a full detail is not mutated');
  const fullRow = audit.list().filter(function (one) {
    return String(one.summary).indexOf(tag + ' full') >= 0;
  })[0];
  t.check(fullRow && !fullRow.detail.sessionId,
          'a detail that already holds twelve keys gains no sessionId',
          JSON.stringify(fullRow && fullRow.detail));

  audit.withSource({ req: req }, function () {
    audit.audit({ action: 'protocol.call', detail: tag + ' sentence' });
    audit.audit({ action: 'protocol.call', summary: tag + ' noted',
                  detail: 'the note' });
  });
  const sentence = audit.list().filter(function (one) {
    return String(one.summary).indexOf(tag + ' sentence') >= 0;
  })[0];
  t.check(sentence && sentence.detail.sessionId === held.id &&
          !sentence.detail.note,
          'a sentence with no summary stays the summary',
          JSON.stringify(sentence && { summary: sentence.summary,
                                       detail: sentence.detail }));
  const noted = audit.list().filter(function (one) {
    return String(one.summary).indexOf(tag + ' noted') >= 0;
  })[0];
  t.equal(noted && noted.detail && noted.detail.note, 'the note',
          'a sentence beside a summary is kept as note');
  t.equal(noted && noted.detail && noted.detail.sessionId, held.id,
          'and that row still names the session');

  t.log.info('=== the filter is an exact match of detail.sessionId ===');
  audit.audit({ action: 'protocol.call', summary: tag + ' near',
                target: held.id, detail: { sessionId: 'sid-near' } });
  audit.audit({ action: 'protocol.call', summary: tag + ' far',
                target: 'sid-near', detail: { sessionId: 'sid-far' } });
  const near = adminViews.auditView({ session: 'sid-near', q: tag,
                                      per: 100 });
  const got = summaries(near.filtered);
  t.check(got.some(function (s) { return s.indexOf(' near') >= 0; }) &&
          !got.some(function (s) { return s.indexOf(' far') >= 0; }),
          'the session filter matches detail.sessionId and not the target',
          JSON.stringify(got));
  t.equal(near.json.filter.session, 'sid-near',
          'the reply says which session it filtered on');
  const spaced = adminViews.auditView({ session: ' sid-near ', q: tag,
                                        per: 100 });
  t.equal(spaced.json.filter.session, 'sid-near',
          'a surrounding space is trimmed');
  t.equal(summaries(spaced.filtered).length, got.length,
          'and the trimmed value matches the same rows');
  const otherCase = adminViews.auditView({ session: 'SID-NEAR', q: tag,
                                           per: 100 });
  t.equal(otherCase.filtered.length, 0,
          'the match is case-sensitive');
  t.equal(otherCase.json.filter.session, 'SID-NEAR',
          'and a value that matches nothing is still echoed');
  const open = adminViews.auditView({ session: '', q: tag + ' near',
                                      per: 100 });
  t.equal(open.json.filter.session, null,
          'an empty session filter is no filter');
  t.check(open.filtered.length >= 1,
          'and it still returns the row');

  t.log.info('=== an API call keeps the browser session ===');
  const httpRow = audit.recordHttp(reqFor(held.pair, '/admin-api/audit'),
    { statusCode: HttpStatus.OK, locals: { apiCaller: { name:
      'token-subject' } } },
    { matched: true, route: '/admin-api/audit' });
  t.equal(httpRow && httpRow.actor, 'token-subject',
          'the actor stays the token subject');
  t.equal(httpRow && httpRow.detail && httpRow.detail.sessionId, held.id,
          'and the row still names the browser\'s sid');
  t.equal(httpRow && httpRow.action, 'api.read',
          'a GET of /admin-api is api.read');

  t.log.info('=== the error page shows the sid beside the incident ===');
  const words = {
    text: function (key) {
      return String(key);
    },
    html: function (key) {
      return String(key);
    }
  };
  const bare = ErrorPage.footer(words, [], 4, new Date(0));
  t.check(bare.indexOf('errorPages.incident') >= 0 &&
          bare.indexOf('errorPages.session') < 0,
          'no session row when the browser holds none');
  let signed = '';
  audit.withSource({ req: req }, function () {
    signed = ErrorPage.footer(words, [], 4, new Date(0));
  });
  t.check(signed.indexOf('errorPages.session') >= 0 &&
          signed.indexOf(held.id) >= 0,
          'the sid is shown when the browser holds one',
          signed.slice(signed.indexOf('errorPages.incident'),
                       signed.indexOf('errorPages.incident') + 240));

  t.log.info('=== the export names the session and does not redact it ===');
  const child = exportChild();
  let report = null;
  const line = String(child.stdout || '').split('\n').filter(function (one) {
    return one.charAt(0) === '{';
  }).pop();
  try {
    report = JSON.parse(line || '');
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    report = null;
  }
  t.check(child.status === 0 && report && report.session === 'sid-1' &&
          report.attrSid === 'sid-1' && report.token === '[redacted]' &&
          report.filled === 'sid-1' &&
          report.sd.indexOf('session="sid-1"') >= 0 &&
          report.emptySession === '' &&
          report.emptySd.indexOf('session=""') >= 0 &&
          report.blank === '',
          'canonical session, the placeholder, structured data, ' +
          'and token redaction leaves sessionId',
          JSON.stringify(report) + '\n' +
          String(child.stderr || '').slice(-500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'audit session filter',
  describe: 'every audit row recorded for a signed-in browser names that ' +
            'session\'s stable sid, and /admin/audit filters on it exactly',
  run: run
};
