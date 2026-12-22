// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: polled_request_answer_once.js
//
// ===========================================================================
// A PERSON'S ANSWER TO A CIBA REQUEST OR A DEVICE AUTHORIZATION IS GIVEN
// ONCE, ON EVERY NODE (#2845, #1590).
//
// `Ciba.answer()` and `DeviceAuthorization.answer()` found the request
// pending on their own copy of a replicated row and recorded the answer.
// Two answers given at two nodes inside the replication window were both
// accepted: a denial at one node, after an approval at the other, was
// answered as having worked, and the client may already have redeemed the
// approval. Each answer is now claimed first in the cluster's claim table.
//
// ANOTHER NODE is the request's row as it was before the first answer, as a
// node that has not heard of it holds it; the claims are in one table both
// share (`cluster_single_use_credentials.js`'s, with postgres's semantics).
// For each of the two kinds:
//
//   A  approved at one node, then denied at another that had not heard: the
//      denial is refused as already answered (STS-OAUTH-1032), and the
//      approval stands
//   B  CONCURRENCY: of ten answers to one request at once, approvals and
//      denials, exactly one is accepted and the rest are told it was
//      answered
//   C  a claim store that cannot be asked refuses the answer (fail closed,
//      STS-OAUTH-1033) and records nothing
//   D  the portal's device page does not count an already-answered code as
//      a wrong guess; D2 a claim store that cannot be asked is a 503 with
//      Retry-After there, not a 400 (the #2927 review)
//
// B holds each answer on its own stale copy, before and after its claim's
// wait, so only the claim can refuse (the #2927 review).
// ===========================================================================

delete process.env.CONFIG_FILE;

const HttpStatus = require('../common/http_status');
const config = require('../common/config');
const persistence = require('../persistence/persistence');
const claims = require('../cluster/cluster_claims');

const log = require('bunyan').createLogger({
  name: 'polled_request_answer_once',
  level: process.env.LOG_LEVEL || 'info' });

const OWNER = 'answer-once-owner';

// The two kinds: how a request is made, answered, read and put back as a
// node that has not heard of an answer holds it.
// A device code's row as this node holds it.
function rowOf(made) {
  log.debug("Entering rowOf().");
  const realms = require('../common/realms');
  log.debug("Leaving rowOf().");
  return realms.handleFor('oauth2.deviceCodes')
    .read(realms.currentId(), 'd|' + made.deviceKey).value;
}

function kinds() {
  log.debug("Entering kinds().");
  const ciba = require('../oauth-oidc/ciba');
  const device = require('../oauth-oidc/device_authorization');
  log.debug("Leaving kinds().");
  return [{
    name: 'a CIBA request',
    make: function () {
      const r = ciba.create({ clientId: 'app', username: OWNER,
                              scope: 'openid', mode: 'poll' }).record;
      return { key: r.key, secret: r.id };
    },
    answer: function (made, approve) {
      return ciba.answer(made.key, OWNER, approve, { acr: 'x' });
    },
    state: function (made) {
      return ciba.get(made.key).state;
    },
    read: function (made) {
      return structuredClone(ciba.get(made.key));
    },
    put: function (made, before) {
      Object.assign(ciba.get(made.key), structuredClone(before));
    }
  }, {
    name: 'a device authorization',
    make: function () {
      const r = device.create('app', 'App', 'openid', '');
      return { deviceCode: r.deviceCode, userCode: r.userCode,
               deviceKey: r.deviceKey, userCodeKey: r.userCodeKey };
    },
    answer: function (made, approve) {
      return device.answer(made.userCode, OWNER, approve, { acr: 'x' });
    },
    // The row as held, not a poll: a poll this soon is slow_down.
    state: function (made) {
      return rowOf(made).state;
    },
    read: function (made) {
      return structuredClone(rowOf(made));
    },
    // The row as it was, and the user code's pointer the answer removed.
    put: function (made, before) {
      const realms = require('../common/realms');
      const codes = realms.handleFor('oauth2.deviceCodes');
      codes.restore(realms.currentId(), 'd|' + made.deviceKey,
                    structuredClone(before));
      codes.restore(realms.currentId(), 'u|' + made.userCodeKey,
                    made.deviceKey);
    }
  }];
}

async function check(t, kind, shared) {
  log.debug("Entering check(). " + kind.name);
  // A.
  const one = kind.make();
  const before = kind.read(one);
  const approved = await kind.answer(one, true);
  const atA = kind.state(one);
  kind.put(one, before);
  const denied = await kind.answer(one, false);
  t.check(approved.ok === true && atA === 'approved' &&
          denied.ok === false && denied.answered === true &&
          denied.errorCode === 'STS-OAUTH-1032' &&
          kind.state(one) === 'pending',
          'A. ' + kind.name + ' approved at one node, then denied at a node ' +
          'that had not heard of it: the denial is refused as already ' +
          'answered, not told it worked',
          JSON.stringify([approved.ok, atA, denied, kind.state(one)]));
  // B.
  // EACH ANSWER ON ITS OWN STALE COPY (the #2927 review): the row is put
  // back as it was before every answer, and again when each answer's claim
  // returns, so every answer reads `pending` both before and after its
  // wait, as ten nodes that had not heard of each other would. Only the
  // claim can then refuse nine of them.
  const many = kind.make();
  const held = kind.read(many);
  const realClaim = shared.claimOnce;
  shared.claimOnce = function () {
    return realClaim.apply(shared, arguments).then(function (answer) {
      kind.put(many, held);
      return answer;
    });
  };
  let answers;
  try {
    answers = await Promise.all(Array.from({ length: 10 },
      function (_x, i) {
        kind.put(many, held);
        return kind.answer(many, i % 2 === 0);
      }));
  } finally {
    shared.claimOnce = realClaim;
  }
  const won = answers.filter(function (a) {
    return a.ok;
  });
  const told = answers.filter(function (a) {
    return !a.ok && a.answered;
  });
  t.check(won.length === 1 && told.length === 9,
          'B. of ten answers to ' + kind.name + ' at once, approvals and ' +
          'denials, one is accepted and nine are told it was answered',
          won.length + ' accepted, ' + told.length + ' told');
  // C.
  const down = kind.make();
  shared.failing = true;
  let refused;
  try {
    refused = await kind.answer(down, true);
  } finally {
    shared.failing = false;
  }
  t.check(refused.ok === false && refused.errorCode === 'STS-OAUTH-1033' &&
          !refused.answered && kind.state(down) === 'pending',
          'C. ' + kind.name + ': a claim store that cannot be asked refuses ' +
          'the answer and records nothing (fail closed)',
          JSON.stringify([refused, kind.state(down)]));
  log.debug("Leaving check().");
}

// D: the portal's device page, over the real module.
async function portalDevice(t, shared) {
  log.debug("Entering portalDevice().");
  const device = require('../oauth-oidc/device_authorization');
  const PortalDevice = require('../portal/portal_device');
  const Klass = PortalDevice.PortalDevice;
  const page = new Klass(Klass.defaultDeps());
  const made = device.create('app', 'App', 'openid', '');
  const before = structuredClone(rowOf(made));
  await device.answer(made.userCode, OWNER, true, { acr: 'x' });
  const realms = require('../common/realms');
  const codes = realms.handleFor('oauth2.deviceCodes');
  codes.restore(realms.currentId(), 'd|' + made.deviceKey, before);
  codes.restore(realms.currentId(), 'u|' + made.userCodeKey, made.deviceKey);
  let refusedWith = '';
  const ctx = {
    refuse: function (_res, _status, code) {
      refusedWith = code;
      return null;
    },
    audit: { record: function () {
      return undefined;
    } },
    translatorFor: function () {
      return { text: function (k) {
        return k;
      } };
    },
    json: function () {
      return null;
    },
    PORTAL: '/portal'
  };
  const caller = { username: OWNER, signOn: { id: 's1' },
                  session: { id: 's1' } };
  const key = page.countKey(caller);
  // The page's own count of wrong codes, per session.
  const counted = function () {
    const seen = page.wrong.get(key);
    return seen ? seen.count : 0;
  };
  const was = counted();
  await page.answer(ctx, {}, caller, { action: 'deny',
                                       user_code: made.userCode });
  const now = counted();
  t.check(refusedWith === 'STS-PORTAL-0095' && was === 0 && now === 0,
          'D. the portal\'s device page refuses an already-answered code ' +
          'and does not count it as a wrong guess',
          JSON.stringify([refusedWith, was, now]));
  // D2 (the #2927 review): a claim store that cannot be asked is a 503
  // with Retry-After under STS-OAUTH-1033, not the 400 of a code that
  // matched nothing, and is not counted as a wrong guess either.
  const down = device.create('app', 'App', 'openid', '');
  const headers = {};
  const res = { set: function (name, value) {
    headers[name] = value;
  } };
  refusedWith = '';
  let status = 0;
  ctx.refuse = function (_res, given, code) {
    status = given;
    refusedWith = code;
    return null;
  };
  shared.failing = true;
  try {
    await page.answer(ctx, res, caller, { action: 'approve',
                                          user_code: down.userCode });
  } finally {
    shared.failing = false;
  }
  t.check(status === HttpStatus.SERVICE_UNAVAILABLE &&
          refusedWith === 'STS-OAUTH-1033' &&
          Number(headers['Retry-After']) > 0 && counted() === 0,
          'D2. a claim store that cannot be asked: the device page answers ' +
          '503 with Retry-After (STS-OAUTH-1033), not a 400, and counts no ' +
          'wrong guess', JSON.stringify({ status: status, code: refusedWith,
                                         headers: headers,
                                         wrong: counted() }));
  log.debug("Leaving portalDevice().");
}

async function run(t) {
  log.debug("Entering run().");
  const shared = require('./cluster_single_use_credentials').sharedStore();
  const real = persistence.clusterStore;
  const set = [['oauth2.ciba', true], ['oauth2.cibaMaxPendingPerPerson', 100],
               ['oauth2.deviceAuthorization', true]];
  require('../ldap/ldap_server').createUser(OWNER, { invent: false });
  set.forEach(function (pair) {
    config.setOverride(pair[0], pair[1]);
  });
  persistence.clusterStore = function () {
    return shared;
  };
  claims.reset();
  try {
    for (const kind of kinds()) {
      await check(t, kind, shared);
    }
    await portalDevice(t, shared);
  } finally {
    persistence.clusterStore = real;
    claims.reset();
    set.forEach(function (pair) {
      config.clearOverride(pair[0]);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'polled_request_answer_once',
  describe: 'a person\'s answer to a CIBA request or a device ' +
            'authorization is accepted once across the cluster: a second ' +
            'answer at another node is refused as already answered (#2845)',
  run: run
};
