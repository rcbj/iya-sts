// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_rules.js
//
// ===========================================================================
// THE RULES OF KAIF THAT NEED NO REGISTER (#3625; draft-lundholm-kaif-00).
//
//   A. A tier value, and what is not one.
//   B. The tier of a value, at each boundary and in the gaps between two.
//   C. What a scope covers: exact, one whole segment, never a substring.
//   D. How long a token lives.
//   E. How far work goes on: the flag, the tier, the depth and a cycle.
// ===========================================================================

const Rules = require('../oauth-oidc/kaif_rules');

const log = require('bunyan').createLogger({
  name: 'kaif_rules', level: process.env.LOG_LEVEL || 'info' });

function values(t) {
  log.debug('Entering values().');
  [[undefined, 0], ['', 0], [null, 0], ['0', 0], ['0.65', 0.65], [1, 1],
    ['1.0', 1]].forEach(function (one) {
    t.equal(Rules.valueOf(one[0]), one[1], 'A. ' + JSON.stringify(one[0]) +
            ' is ' + one[1]);
  });
  ['1.01', '-0.1', 'high', '0.5 ', '5e-1', '.5', '0,5', NaN, {}, true, [0.9]]
    .forEach(function (one) {
      t.equal(Rules.valueOf(one), null, 'A. ' + String(one) + ' (' +
              typeof one + ') is no value');
    });
  log.debug('Leaving values().');
}

function tiers(t) {
  log.debug('Entering tiers().');
  [[0, 'PROVISIONAL'], [0.49, 'PROVISIONAL'], [0.495, 'PROVISIONAL'],
    [0.5, 'STANDARD'], [0.695, 'STANDARD'], [0.7, 'VERIFIED'],
    [0.899, 'VERIFIED'], [0.9, 'TRUSTED'], [1, 'TRUSTED']]
    .forEach(function (one) {
      t.equal(Rules.tierOf(one[0]).tier, one[1], 'B. ' + one[0] + ' is ' +
              one[1]);
    });
  [null, -0.1, 1.1, NaN].forEach(function (one) {
    t.equal(Rules.tierOf(one), null, 'B. ' + one + ' is of no tier');
  });
  t.equal(JSON.stringify(Rules.TIERS.map((one) => [one.ttl, one.depth])),
          JSON.stringify([[300, 0], [600, 0], [900, 2], [900, 3]]),
          'B. the lifetimes are section 4\'s, and STANDARD goes no deeper');
  log.debug('Leaving tiers().');
}

function scopes(t) {
  log.debug('Entering scopes().');
  const yes = [['invoke:completion', 'invoke:completion'],
    ['vault:read:*', 'vault:read:key'], ['vault:*:key', 'vault:read:key'],
    ['admin:*', 'admin:revoke'], ['vault:read:*', 'vault:read:*'],
    ['payments', 'payments']];
  const no = [['vault:read', 'vault:read:key'], ['vault:read:*', 'vault:read'],
    ['vault:read:*', 'vault:read:key:old'], ['vault:read:k', 'vault:read:key'],
    ['vault:read:key', 'vault:read:*'], ['vault:re*', 'vault:read'],
    ['*', 'vault:read'], ['vault:*', 'Vault:read'], ['a::b', 'a::b'],
    ['a:*', 'a:'], ['a:*', 'a:b c'], ['a:*', '']];
  yes.forEach(function (one) {
    t.equal(Rules.covers([one[0]], one[1]), true, 'C. "' + one[0] +
            '" covers "' + one[1] + '"');
  });
  no.forEach(function (one) {
    t.equal(Rules.covers([one[0]], one[1]), false, 'C. "' + one[0] +
            '" does not cover "' + one[1] + '"');
  });
  t.equal(Rules.uncovered(['a:*', 'b'], ['a:x', 'b', 'c', 'a']).join(), 'c,a',
          'C. what is not covered is named, in order');
  t.equal(Rules.covers([], 'a'), false, 'C. nothing held covers nothing');
  log.debug('Leaving scopes().');
}

function lifetimes(t) {
  log.debug('Entering lifetimes().');
  const standard = Rules.tierOf(0.5);
  t.equal(Rules.lifetime(standard, 1000, [9000]), 600, 'D. the tier\'s');
  t.equal(Rules.lifetime(standard, 1000, [9000, 1200.9]), 200,
          'D. or what is left of what it is made from');
  t.equal(Rules.lifetime(standard, 1000, [1000]), 0, 'D. none at its end');
  t.equal(Rules.lifetime(standard, 1000, [900]), 0, 'D. nor after it');
  t.equal(Rules.lifetime(standard, 1000, [NaN]), 0,
          'D. nor where the end cannot be read');
  log.debug('Leaving lifetimes().');
}

function onward(t) {
  log.debug('Entering onward().');
  const base = { depth: 0, maySubDelegate: true, parent: Rules.tierOf(0.7),
    limit: 5, chain: ['person', 'agent-1'], agent: 'agent-2' };
  const ask = function (change) {
    log.debug('Entering ask().');
    const got = Rules.goesOn(Object.assign({}, base, change));
    log.debug('Leaving ask().');
    return got.ok ? got.depth : got.why;
  };
  t.equal(ask({}), 1, 'E. a VERIFIED agent passes work on, one deeper');
  t.equal(ask({ depth: 1 }), 2, 'E. and to its tier\'s depth');
  t.equal(ask({ depth: 2 }), 'depth', 'E. and no further');
  t.equal(ask({ depth: 2, parent: Rules.tierOf(1) }), 3, 'E. TRUSTED does');
  t.equal(ask({ limit: 0 }), 'depth', 'E. the delegation\'s limit holds');
  t.equal(ask({ limit: NaN }), 'depth', 'E. one that cannot be read too');
  t.equal(ask({ parent: Rules.tierOf(0.5) }), 'tier', 'E. STANDARD may not');
  t.equal(ask({ parent: Rules.tierOf(0) }), 'tier', 'E. nor PROVISIONAL');
  t.equal(ask({ parent: null }), 'tier', 'E. nor one of no tier');
  [undefined, false, 'true', 1].forEach(function (one) {
    t.equal(ask({ maySubDelegate: one }), 'flag', 'E. nor without the flag: ' +
            JSON.stringify(one));
  });
  [undefined, -1, 0.5, '0'].forEach(function (one) {
    t.equal(ask({ depth: one }), 'depth', 'E. a depth of ' +
            JSON.stringify(one) + ' is refused');
  });
  t.equal(ask({ agent: 'agent-1' }), 'cycle', 'E. nobody acts twice');
  t.equal(ask({ agent: '' }), 'cycle', 'E. and nobody is not somebody');
  log.debug('Leaving onward().');
}

async function run(t) {
  log.debug('Entering run().');
  values(t);
  tiers(t);
  scopes(t);
  lifetimes(t);
  onward(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'kaif_rules',
  describe: 'KAIF\'s tiers, scopes, lifetimes and depth (#3625)',
  run: run
};
