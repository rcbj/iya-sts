// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/authorization_server_room.js
//
// ===========================================================================
// NAMES STRANGERS MADE DO NOT KEEP AN ADMINISTRATOR FROM MAKING ONE
// (2026-12-22).
//
// A name in a URL path makes an authorization server profile, up to
// `oauth2.maxAuthorizationServerProfiles`. Anybody could fill that, and
// creating a profile was then refused.
//
//   A  a full registry of requested names: a request adds no more, and
//      `create()` does, dropping the one asked for longest ago
//   B  a requested name somebody configured is never dropped
//   C  a registry full of configured profiles refuses, as it did
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'authorization_server_room', level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const servers = require('../oauth-oidc/authorization_servers');

const REALM = 'as-room';
const HELD = 4;

function ids() {
  log.debug("Entering ids().");
  log.debug("Leaving ids().");
  return servers.list().map(function (one) { return one.id; }).sort();
}

async function inRealm(t) {
  log.debug("Entering inRealm().");
  const before = servers.count();
  const names = [];
  for (let i = 0; before + i < HELD; i++) {
    names.push('asked-' + i);
    servers.ensure('asked-' + i, { autoCreated: true, seen: true });
    // The order they were asked in is what is dropped by.
    await new Promise(function (resolve) { setTimeout(resolve, 3); });
  }
  t.check(servers.count() === HELD, 'A. the registry is full',
          JSON.stringify(ids()));
  t.check(servers.ensure('one-more', { autoCreated: true, seen: true }) ===
          null && ids().indexOf('one-more') < 0,
          'A. a request adds no more, and drops none', JSON.stringify(ids()));
  const configured = await servers.setMember(names[0], 'x_note', 'kept');
  t.check(configured && configured.ok !== false,
          'B. an administrator configures the oldest',
          JSON.stringify(configured));
  const made = servers.create({ id: 'tenant' });
  t.check(made.ok === true && ids().indexOf('tenant') >= 0,
          'A. an administrator makes a profile all the same',
          JSON.stringify(made));
  t.check(ids().indexOf(names[0]) >= 0,
          'B. and the configured one is still there', JSON.stringify(ids()));
  t.check(ids().indexOf(names[1]) < 0 && servers.count() === HELD,
          'A. the one asked for longest ago gave way', JSON.stringify(ids()));
  let last = null;
  for (let i = 0; i < HELD; i++) {
    last = servers.create({ id: 'tenant-' + i });
  }
  t.check(last.ok === false && servers.count() === HELD &&
          ids().indexOf(names[0]) >= 0,
          'C. with nothing but configured profiles left, it refuses',
          JSON.stringify([last, ids()]));
  log.debug("Leaving inRealm().");
}

async function run(t) {
  log.debug("Entering run().");
  const made = realms.get(REALM) ? { ok: true } :
    realms.create({ id: REALM, name: REALM });
  t.check(made.ok, 'a realm of this run\'s own',
          (made.errors || []).join(' '));
  realms.setOverride(REALM, 'oauth2.maxAuthorizationServerProfiles', HELD);
  await realms.run(REALM, function () {
    return inRealm(t);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'authorization_server_room',
  describe: 'authorization server names made by requests give way to one an ' +
            'administrator creates',
  run: run
};
