// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation.js
//
// ===========================================================================
// AN OPERATION BARRED BY NAME IS BARRED HOWEVER ITS SCOPE IS WRITTEN, AND ONE
// BARRED BY ITS IDENTIFIER IS THAT API'S ONLY (#3028, section 23), through
// the real registers, policies and doors.
//
// Two APIs each declare the permissions `shred` and `file` under a base of
// their own. A never list (the realm's `agents.neverOperations`, or an
// agent's own `forbiddenOperations`) names `shred`, or the payroll API's
// `shred` by its whole identifier. A delegation lists both permissions in
// one spelling: the bare name, the identifier, the identifier with its
// scheme and host in upper case, with a trailing `/`, with a query, with a
// fragment, with user information, or with `//` in its path. An identifier
// whose `/` is escaped (`%2F`) names no permission, and nothing bars it.
// Each is asked for at the API's audience and at its permission base (the
// `aud` a token carries), at every door:
//
//   * issue: a token exchange, a GNAP grant, and the last question before
//     an approval is spent;
//   * approval: whether a person may be asked, and an authorization detail;
//   * use: what introspection reads of a token (`agent_renewal.use()`) and
//     of a GNAP token, a refresh, an AuthZEN question and an external
//     authorization check.
//
//   1. with nothing barred, each door answers as it would;
//   2. barred by name, `shred` is refused in every spelling at every door,
//      at either API, and `file` is answered as in 1;
//   3. barred by name on the agent's own list, the same;
//   4. barred by the payroll identifier, the payroll `shred` is refused in
//      every spelling, its bare name included, and the ledger API's `shred`
//      is answered as in 1;
//   5. barred by that identifier on the agent's own list, the same;
//   6. where the permissions cannot be read, a question is refused;
//   7. a token's scope one of whose spellings is barred is not good for it;
//   8. an address's written origin is used only where a parser reads it;
//   9. two applications one folded key names are warned of.
//
// A resource beneath an API (`https://payroll.example/api/records/42`) is
// asked about at every door that takes one, for three of the spellings: it
// is at the API whose base its path begins with.
//
// THE FILE IS FIVE SINCE #3690, which run at the same time: together they took
// most of the 300 s one file is given. Each has a realm of its own with all
// six APIs, and none needs another:
//
//   * this one: two APIs each at a path (1 to 5), and 6 to 9;
//   * `agent_never_by_operation_origin.js`: an API at its bare origin;
//   * `agent_never_by_operation_upper.js`: one whose host is in capitals;
//   * `agent_never_by_operation_nearer.js`: an API beneath another's origin,
//     barred by its own identifier;
//   * `agent_never_by_operation_shorter.js`: the same API, and the identifier
//     of the one at the origin, which does not bar it.
//
// What they share is `tools/agent_never_kit.js`.
//
// A door's answer is the code it refused with, `dropped` where it issued
// without that scope, or '' for a yes.
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const kit = require('./tools/agent_never_kit');

const log = require('bunyan').createLogger({ name: 'agent_never_by_operation',
  level: process.env.LOG_LEVEL || 'info' });

const { NEVER, PAYROLL, LEDGER, ORIGIN, SPELLINGS } = kit;

// The origin an address wrote is used only where it is the one a URL parser
// reads but for case: a parser reads a `\` as a `/`.
function origins(t) {
  log.debug('Entering origins().');
  const ops = require('../common/agent_operations');
  t.check(ops.writtenOrigin('https://Upper.example/api') ===
    'https://Upper.example', '8. an origin written in capitals is kept');
  t.check(ops.writtenOrigin('https://u@Upper.example/api') ===
    'https://Upper.example', '8. without its user information');
  t.check(ops.writtenOrigin('https://y.example\\@x.example/z') === '',
    '8. an origin a parser reads as another host is not used',
    ops.writtenOrigin('https://y.example\\@x.example/z'));
  const app = ops.applicationAt('https://cee.example\\@Upper.example/api/r');
  t.check(!!app && app.identifier === ORIGIN.application,
    '8. that address is at the host the parser reads',
    app ? app.identifier : 'none');
  log.debug('Leaving origins().');
}

// Two applications whose audiences, and two whose permission bases, differ
// only in how the host is written: a folded lookup finds both, answers the
// first and warns as an exact duplicate does.
function duplicates(t, k) {
  log.debug('Entering duplicates().');
  const applications = require('../common/applications');
  [['nbo-dup-1', 'https://Dup.example/api', 'https://Dup.example/p/'],
    ['nbo-dup-2', 'https://dup.example/api', 'https://dup.example/p/']]
    .forEach(function (one) {
      world.must(k.applications.createApplication({
        identifier: one[0], kind: 'oauth2-client', name: one[0],
        protocols: ['oauth2'], fields: { oauthClientId: [one[0]],
          oauthAudience: [one[1]], oauthPermissionBaseUri: one[2],
          oauthPermission: ['shred|Shred a record'] } }), one[0]);
    });
  const proto = require('bunyan').createLogger({ name: 'probe' })
    .constructor.prototype;
  const warn = proto.warn;
  const logged = [];
  proto.warn = function (msg) {
    logged.push(String(msg));
    return warn.apply(this, arguments);
  };
  let audience = null;
  let base = null;
  let permission = null;
  try {
    audience = applications.forAudienceKey('https://DUP.EXAMPLE/api');
    base = applications.forPermissionBaseKey('https://DUP.EXAMPLE/p/');
    permission = applications.forPermissionKey('https://DUP.EXAMPLE/p/shred');
  } finally {
    proto.warn = warn;
  }
  const warned = (what) => logged.filter((line) =>
    /STS-REG-0026/.test(line) && line.indexOf('the ' + what + ' "') >= 0 &&
    /nbo-dup-1, nbo-dup-2|Dup\.example\/p\/shred, https/.test(line)).length;
  t.check(!!audience && audience.identifier === 'nbo-dup-1' &&
    warned('audience') === 1, '9. two audiences one folded key: the first, ' +
    'and STS-REG-0026', JSON.stringify(logged.filter((line) =>
      /STS-REG-0026/.test(line))));
  t.check(!!base && base.identifier === 'nbo-dup-1' &&
    warned('permission base') === 1, '9. two permission bases one folded ' +
    'key: the first, and STS-REG-0026');
  t.check(!!permission && warned('permission') === 1, '9. two permissions ' +
    'one folded key: one, and STS-REG-0026');
  ['nbo-dup-1', 'nbo-dup-2'].forEach(function (one) {
    k.applications.deleteApplication(one, { actor: 'test' });
  });
  log.debug('Leaving duplicates().');
}

// What a register that cannot be read is refused with.
const UNKNOWN = 'STS-AGENT-0123';

// A declared permission that cannot be read refuses the question.
async function unreadable(t, k) {
  log.debug('Entering unreadable().');
  const applications = require('../common/applications');
  const w = kit.delegated(k, PAYROLL, 'identifier');
  const file = SPELLINGS.identifier(PAYROLL, 'file');
  const real = applications.forPermission;
  applications.forPermission = function () {
    throw new Error('the test: the permissions cannot be read');
  };
  // The doors whose question is the verdict's alone. A token exchange reads
  // the permissions before it asks, and is refused there.
  const asked = ['AuthZEN', 'use', 'approval asked', 'refresh'];
  const all = kit.doors(k, w, PAYROLL, file, PAYROLL.audience);
  const got = {};
  try {
    for (const name of asked) {
      got[name] = await all[name]();
    }
  } finally {
    applications.forPermission = real;
  }
  asked.forEach((name) => t.check(!!got[name],
    '6. unreadable permissions refuse: ' + name, JSON.stringify(got[name])));
  // The others read the permissions before they ask, and refuse there. An
  // approval is asked about the operation alone, so the verdict reads them.
  t.equal(got['approval asked'], UNKNOWN, '6. an approval is refused as a ' +
    'verdict nobody can act on');
  log.debug('Leaving unreadable().');
}

// A token whose identifier spelling a never list barred and whose bare
// name the verdict kept is not good for that scope: either spelling barred
// bars it. The verdict is stubbed to drop only the identifier.
async function eitherSpelling(t) {
  log.debug('Entering eitherSpelling().');
  const issuance = require('../common/agent_issuance');
  const renewal = require('../oauth-oidc/agent_renewal');
  const id = PAYROLL.base + 'shred';
  const real = issuance.mayUse;
  issuance.mayUse = function () {
    return { ok: true, refused: null, policy: null, advice: [],
      kept: [{ scope: 'openid' }, { scope: 'shred' },
        { target: PAYROLL.base }],
      dropped: [{ question: { scope: id }, reason: 'never', code: NEVER,
        why: 'the test' }] };
  };
  let got = null;
  try {
    got = renewal.use({ relationshipId: 'a-delegation', sessionId: 's',
      sts_agent: 'urn:uuid:an-agent', scope: 'openid shred',
      aud: PAYROLL.base });
  } finally {
    issuance.mayUse = real;
  }
  t.check(!!got && got.code === '' && got.scope === 'openid',
    '7. the bare name kept and the identifier barred: the token is not ' +
    'good for it', JSON.stringify(got));
  log.debug('Leaving eitherSpelling().');
}

async function run(t) {
  log.debug('Entering run().');
  await kit.inApis(async function (k, lists) {
    for (const api of [PAYROLL, LEDGER]) {
      await kit.everySpelling(t, k, lists, api, PAYROLL, []);
    }
    origins(t);
    duplicates(t, k);
    await unreadable(t, k);
    await eitherSpelling(t);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation',
  describe: 'an operation barred by name is barred however its scope is ' +
            'written, and one barred by its identifier is that API\'s ' +
            'only, at every door (#3028)',
  run: run
};
