// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: claim_locales.js
//
// Language-tagged claims (#1328). The behaviour runs in a child, because
// this suite is one process and setDirectory would replace the slot the
// directory filled. This file also holds that the document stays out of a
// verifiable credential and out of SCIM, and that every directory hook that
// applies another process's change tells the module (#2596).
// ---------------------------------------------------------------------------

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

function walk(dir, into) {
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (ent) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      walk(full, into);
    } else if (/\.(js|ts)$/.test(ent.name)) {
      into.push(full);
    }
  });
}

function run(t) {
  const log = t.log;
  log.debug('Entering run().');
  const vc = fs.readFileSync(path.join(ROOT, 'oid4vc', 'vc_claims.ts'),
    'utf8');
  t.check(vc.indexOf('stsLocalizedClaims') < 0,
    'a verifiable credential does not copy stsLocalizedClaims',
    'oid4vc/vc_claims.ts names the attribute');

  const scim = [];
  walk(path.join(ROOT, 'scim'), scim);
  const named = scim.filter(function (file) {
    return fs.readFileSync(file, 'utf8').indexOf('stsLocalizedClaims') >= 0;
  });
  t.check(named.length === 0,
    'SCIM does not read or write stsLocalizedClaims',
    named.join(', '));

  // #2596: every persistence hook that applies another process's change
  // tells claim_locales.ts, which the entry observer never does. Each hook
  // is read from its name to the next hook's.
  const ldap = fs.readFileSync(path.join(ROOT, 'ldap', 'ldap_server.js'),
    'utf8');
  const hooks = [['applyEntry', 'noteLocalizedClaimsApplied('],
                 ['removeEntry', 'noteLocalizedClaimsApplied('],
                 ['restoreLocal', 'noteLocalizedClaimsApplied('],
                 ['forgetEntry', 'noteLocalizedClaimsApplied('],
                 ['replaceRealm', '.realmReplaced(']];
  hooks.forEach(function (pair) {
    const at = ldap.indexOf('\n  ' + pair[0] + ': function (');
    const next = ldap.indexOf('\n  },', at);
    const body = at >= 0 && next > at ? ldap.slice(at, next) : '';
    t.check(body.indexOf(pair[1]) >= 0,
      'the directory hook ' + pair[0] + '() tells claim_locales.ts of a ' +
      'change applied from elsewhere',
      at < 0 ? 'no hook named ' + pair[0] : 'it does not call ' + pair[1]);
  });

  const probe = path.join(ROOT, 'tests', 'tools',
    'claim_locales_probe.js');
  const child = spawnSync(process.execPath, [probe], {
    cwd: ROOT, encoding: 'utf8', timeout: 60000 });
  t.check(child.status === 0,
    'selection, the write caps and discovery run in their own process',
    'status ' + child.status + '\n' +
    String(child.stdout || '') + String(child.stderr || ''));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'claim_locales',
  describe: 'OpenID Connect Core 5.2: one stored language replaces the ' +
            'untagged claim, several add claim#tag, and a bad tag is skipped',
  run: run
};
