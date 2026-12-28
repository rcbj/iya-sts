// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/authorization_server_default.js
//
// ===========================================================================
// THE CONSOLE LISTS THE REALM'S DEFAULT AUTHORIZATION SERVER (#3028).
//
// The unprefixed endpoints are that server whether or not a profile named
// `default` is stored. The list says so, and opening the row writes
// nothing. A stored profile of that id is the same server, and then the
// page can change it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'authorization_server_default',
  level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const servers = require('../oauth-oidc/authorization_servers');
const adminViews = require('../admin-core/admin_views');
const Page = require('../admin-ui/web_authorization_servers');
const kit = require('../admin-ui/web_kit');

const REALM = 'as-default';
const SENTENCE = 'The realm\'s default authorization server is the ' +
  'identity provider: it issues an identity assertion. A named Resource ' +
  'Authorization Server redeems one.';
const UNPREFIXED = {
  oauth: '/.well-known/oauth-authorization-server',
  oidc: '/.well-known/openid-configuration',
  authorize: '/oauth2/authorize',
  token: '/oauth2/token'
};

function urlsMatch(row) {
  log.debug("Entering urlsMatch().");
  const urls = row && row.urls;
  const ok = !!urls && urls.oauth === UNPREFIXED.oauth &&
    urls.oidc === UNPREFIXED.oidc &&
    urls.authorize === UNPREFIXED.authorize &&
    urls.token === UNPREFIXED.token;
  log.debug("Leaving urlsMatch(). " + ok);
  return ok;
}

function storedIds() {
  log.debug("Entering storedIds().");
  const ids = servers.list().map(function (row) { return row.id; });
  log.debug("Leaving storedIds().");
  return ids;
}

async function inRealm(t) {
  log.debug("Entering inRealm().");
  const listed = servers.defaultListed();
  t.check(listed.id === 'default' && listed.createdAt === '' &&
          urlsMatch(listed) && storedIds().indexOf('default') < 0 &&
          servers.count() === 0,
          'A. the default server is listed without a stored profile',
          JSON.stringify({ createdAt: listed.createdAt,
                           urls: listed.urls, stored: storedIds(),
                           count: servers.count() }));

  const list = adminViews.asListJson({ query: {} });
  const rows = list.json.authorizationServers;
  t.check(rows[0] && rows[0].id === 'default' &&
          rows[0].createdAt === '' && list.json.profileCount === 1 &&
          servers.count() === 0,
          'A. the console list starts with that server and stores nothing',
          JSON.stringify({ first: rows[0] && rows[0].id,
                           count: list.json.profileCount,
                           stored: servers.count() }));

  const detail = adminViews.asDetailJson({ query: {} }, 'default');
  t.check(detail.json.found === true && detail.json.createdAt === '' &&
          detail.json.urls &&
          detail.json.urls.token === '/oauth2/token' &&
          servers.count() === 0,
          'A. opening the row does not create a profile',
          JSON.stringify({ found: detail.json.found,
                           createdAt: detail.json.createdAt,
                           stored: servers.count() }));

  const ctx = kit.context();
  const page = Page.body(ctx, list.json);
  t.check(page.indexOf(SENTENCE) >= 0 &&
          page.indexOf('the realm\'s default') >= 0 &&
          page.indexOf('/oauth2/token') >= 0,
          'B. the list says what the default server is',
          'length ' + page.length);

  const drawn = Page.detail(ctx, detail.json);
  t.check(drawn.indexOf(SENTENCE) >= 0 &&
          drawn.indexOf('value="delete"') < 0,
          'B. the unstored row offers no delete',
          drawn.indexOf('value="delete"') < 0 ? 'absent' : 'present');

  const named = servers.create({ id: 'tenant1', label: 'Tenant' });
  const again = adminViews.asListJson({ query: {} });
  const ids = again.json.authorizationServers.map(function (row) {
    return row.id;
  });
  t.check(named.ok === true && ids[0] === 'default' &&
          ids[1] === 'tenant1' && again.json.profileCount === 2 &&
          storedIds().indexOf('default') < 0,
          'C. a named server does not replace the default row',
          JSON.stringify({ ids: ids, stored: storedIds(),
                           ok: named.ok }));

  const made = servers.create({ id: 'default', label: 'Realm' });
  const view = servers.get('default');
  const after = adminViews.asListJson({ query: {} });
  const defaults = after.json.authorizationServers.filter(
    function (row) { return row.id === 'default'; });
  t.check(made.ok === true && view && !!view.createdAt &&
          urlsMatch(view) && defaults.length === 1 &&
          defaults[0].label === 'Realm' && !!defaults[0].createdAt,
          'D. a stored default profile is that same unprefixed server',
          JSON.stringify({ ok: made.ok,
                           createdAt: view && view.createdAt,
                           urls: view && view.urls,
                           n: defaults.length,
                           label: defaults[0] && defaults[0].label }));

  const storedPage = Page.detail(ctx,
    adminViews.asDetailJson({ query: {} }, 'default').json);
  t.check(storedPage.indexOf(SENTENCE) >= 0 &&
          storedPage.indexOf('value="delete"') >= 0,
          'D. the stored profile can be deleted',
          storedPage.indexOf('value="delete"') >= 0
            ? 'present' : 'absent');
  log.debug("Leaving inRealm().");
}

async function run(t) {
  log.debug("Entering run().");
  const made = realms.get(REALM) ? { ok: true } :
    realms.create({ id: REALM, name: REALM });
  t.check(made.ok, 'a realm of this run\'s own',
          (made.errors || []).join(' '));
  await realms.run(REALM, function () {
    return inRealm(t);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'authorization_server_default',
  describe: 'the console lists the realm\'s default authorization server ' +
            'even when no profile is stored',
  run: run
};
