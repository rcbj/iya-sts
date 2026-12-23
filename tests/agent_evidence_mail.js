// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_mail.js
//
// ===========================================================================
// THE WORKLOAD-EVIDENCE LINK (#3028, section 18), in process.
//
// offer stores a hash and a server expiry of fifteen minutes. The
// raw token comes back from reveal once. submit spends that hash
// through cluster_claims.claim, and the text it records is the text
// the submit carried, not a sentence stored with the offer. A second
// submit, a different actor, an expired link, a missing digest, and
// an address on the body are refused. The claim store is the real
// one. The link is mailed to the addressee's directory username.
// A caller-supplied address is not the recipient. A send that
// refuses or throws refuses the offer and leaves nothing to reveal.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const claims = require('../cluster/cluster_claims');
const links = require('../common/agent_evidence_mail');

const log = require('bunyan').createLogger({
  name: 'agent-evidence-mail',
  level: process.env.LOG_LEVEL || 'info'
});

const AGENT = 'STS-AGENT-0260';
const DIGEST_CODE = 'STS-AGENT-0261';
const ADDRESSEE = 'STS-AGENT-0262';
const MAILED = 'STS-AGENT-0300';
const ROLE = 'STS-AGENT-0263';
const ADDRESS_CODE = 'STS-AGENT-0264';
const FULL = 'STS-AGENT-0265';
const REVEAL = 'STS-AGENT-0266';
const TOKEN = 'STS-AGENT-0267';
const UNKNOWN = 'STS-AGENT-0268';
const EXPIRED_CODE = 'STS-AGENT-0269';
const ACTOR_CODE = 'STS-AGENT-0270';
const TEXT_CODE = 'STS-AGENT-0271';
const SPENT = 'STS-AGENT-0272';

const NAME_AGENT = 'Name the agent.';
const NAME_DIGEST = 'Name the workload-evidence digest.';
const NAME_ADDRESSEE = 'Name the person the link is for.';
const BAD_ROLE = 'The link goes to the owner, an operator, or ' +
  'an administrator.';
const ADDRESS = 'The address is not taken from the request.';
const FULL_TEXT = 'The list of workload-evidence links is full.';
const NO_TOKEN = 'That workload-evidence link has no token to reveal.';
const NAME_TOKEN = 'Name the link.';
const UNKNOWN_TEXT = 'No such workload-evidence link.';
const EXPIRED_TEXT = 'That workload-evidence link has expired.';
const ACTOR_TEXT = 'Only the person the link was sent to can submit it.';
const NAME_TEXT = 'Submit the evidence text.';
const LONG_TEXT = 'The evidence text was rejected.';
const SPENT_TEXT = 'That workload-evidence link was already used.';
const NAME_REALM = 'Name the realm.';
const NOT_MAILED = 'The workload-evidence link could not be mailed.';

const START = 1700000000000;
const FIFTEEN_MINUTES = 15 * 60 * 1000;
const AGENT_ID = 'agent-evidence-1';
const REALM = 'evidence-mail';
const DN = 'uid=ada,ou=people,dc=example';
const OFFER_TEXT = 'OFFER-TEXT-MUST-NOT-BE-STORED';
const SUBMIT_TEXT = 'SUBMIT-TEXT-THE-PERSON-WROTE';
const DIGEST = nodeCrypto.createHash('sha256')
  .update('workload-evidence', 'utf8').digest('hex');

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function sha256(text) {
  log.debug('Entering sha256().');
  const out = nodeCrypto.createHash('sha256')
    .update(text, 'utf8').digest('hex');
  log.debug('Leaving sha256().');
  return out;
}

function open(box, cap, patch) {
  log.debug('Entering open().');
  const Type = links.constructor;
  const deps = Type.defaultDeps();
  deps.links = Type.localStore();
  deps.now = function () {
    return box.at;
  };
  if (cap) {
    deps.cap = cap;
  }
  // The directory is not loaded here. A successful send is the
  // default, so a case about the hash is not a case about the relay.
  deps.mail = {
    send: function (_req) {
      return { ok: true, queued: [{}], refused: [] };
    }
  };
  const extra = patch || {};
  const names = Object.keys(extra);
  for (let i = 0; i < names.length; i += 1) {
    deps[names[i]] = extra[names[i]];
  }
  const mail = new Type(deps);
  log.debug('Leaving open().');
  return mail;
}

function body(over) {
  log.debug('Entering body().');
  const fields = {
    agentId: AGENT_ID,
    digest: DIGEST,
    addresseeDn: DN,
    addresseeRole: 'owner',
    realm: REALM
  };
  const out = Object.assign(fields, over || {});
  log.debug('Leaving body().');
  return out;
}

function contains(value, needle) {
  log.debug('Entering contains().');
  const found = JSON.stringify(value).indexOf(needle) >= 0;
  log.debug('Leaving contains().');
  return found;
}

async function prepare(t, what) {
  log.debug('Entering prepare().');
  const box = { at: START };
  const mail = open(box);
  const offered = mail.offer(body());
  if (!offered || offered.ok !== true) {
    t.check(false, what, JSON.stringify(offered));
    log.debug('Leaving prepare(). Not offered.');
    return null;
  }
  const revealed = await mail.reveal({ offerId: offered.offerId });
  if (!revealed || revealed.ok !== true) {
    t.check(false, what, JSON.stringify(revealed));
    log.debug('Leaving prepare(). Not revealed.');
    return null;
  }
  const out = {
    mail: mail,
    box: box,
    token: revealed.token,
    offerId: offered.offerId
  };
  log.debug('Leaving prepare().');
  return out;
}

// An administrator the door identified by this DN.
function callerOf(dn) {
  log.debug('Entering callerOf().');
  log.debug('Leaving callerOf().');
  return { standing: ['administrator'], kind: 'person', name: 'ada', dn: dn,
           keys: [String(dn || '').toLowerCase()].filter(Boolean),
           door: 'admin-api' };
}

function submit(mail, token, text, actorDn) {
  log.debug('Entering submit().');
  const pending = mail.submit({
    token: token,
    text: text,
    caller: callerOf(actorDn)
  });
  log.debug('Leaving submit().');
  return pending;
}

async function happy(t) {
  log.debug('Entering happy().');
  const box = { at: START };
  const mail = open(box);
  const offered = mail.offer(body({
    expiresAt: '2099-01-01T00:00:00.000Z',
    text: OFFER_TEXT,
    attestation: OFFER_TEXT
  }));
  t.check(offered && offered.ok === true && clean(offered),
    '1. the offer is stored', JSON.stringify(offered));
  if (!offered || offered.ok !== true) {
    log.debug('Leaving happy(). Not offered.');
    return Promise.resolve();
  }
  t.equal(offered.expiresAt, START + FIFTEEN_MINUTES,
    '1. the expiry is fifteen minutes, not the body');
  const held = mail.stored({ offerId: offered.offerId });
  t.check(held && held.ok === true && held.link.digest === DIGEST &&
    held.link.spent === false && !contains(held, OFFER_TEXT) &&
    !Object.prototype.hasOwnProperty.call(held.link, 'text') &&
    !Object.prototype.hasOwnProperty.call(held.link, 'token') &&
    !Object.prototype.hasOwnProperty.call(held.link, 'email') &&
    !Object.prototype.hasOwnProperty.call(held.link, 'address'),
    '1. the row keeps the digest and not the offer text',
    JSON.stringify(held));
  const revealed = await mail.reveal({ offerId: offered.offerId });
  t.check(revealed && revealed.ok === true && revealed.token &&
    !contains(offered, revealed.token) && !contains(held, revealed.token),
    '1. reveal returns the token, which was not stored',
    JSON.stringify(revealed));
  if (!revealed || revealed.ok !== true) {
    log.debug('Leaving happy(). Not revealed.');
    return Promise.resolve();
  }
  const again = await mail.reveal({ offerId: offered.offerId });
  expect(t, again, REVEAL, NO_TOKEN,
    '1. a second reveal has no token');
  const after = mail.stored({ offerId: offered.offerId });
  t.equal(after && after.link && after.link.revealedHash,
    sha256(revealed.token),
    '1. the row keeps the hash of the revealed token');
  t.check(after && held.link.tokenHash === after.link.tokenHash &&
    after.link.tokenHash !== after.link.revealedHash,
    '1. and the mailed token\'s hash beside it',
    JSON.stringify(after));
  t.check(after && !contains(after, revealed.token),
    '1. reveal did not write the token onto the row',
    JSON.stringify(after));
  const work = submit(mail, revealed.token, SUBMIT_TEXT, DN)
    .then(function (result) {
      t.check(result && result.ok === true &&
        result.text === SUBMIT_TEXT && result.digest === DIGEST &&
        result.addresseeDn === DN && result.addresseeRole === 'owner' &&
        result.realm === REALM && result.agentId === AGENT_ID &&
        clean(result),
        '1. the text is the submit body and the digest is the offer',
        JSON.stringify(result));
      const row = mail.stored({ offerId: offered.offerId });
      t.check(row && row.ok === true && row.link.spent === true &&
        !contains(row, SUBMIT_TEXT) && !contains(row, OFFER_TEXT) &&
        !contains(row, revealed.token),
        '1. the submitted text is not stored on the link',
        JSON.stringify(row));
      return submit(mail, revealed.token, 'a second sentence', DN);
    }).then(function (second) {
      expect(t, second, SPENT, SPENT_TEXT,
        '1. a second submit is refused');
      return claims.claim({
        scope: 'agent-evidence',
        value: after.link.tokenHash,
        ttlMs: 60000,
        realm: REALM
      });
    }).then(function (claimed) {
      t.check(claimed && claimed.ok === false &&
        claimed.reason === 'used',
        '1. the claim store spent the hash in the offer realm',
        JSON.stringify(claimed));
      return claims.claim({
        scope: 'agent-evidence',
        value: revealed.token,
        ttlMs: 60000,
        realm: REALM
      });
    }).then(function (raw) {
      t.check(raw && raw.ok === true,
        '1. the raw token was not the claimed value',
        JSON.stringify(raw));
      log.debug('Leaving happy().');
    });
  log.debug('Leaving happy(). Pending.');
  return work;
}

async function actor(t) {
  log.debug('Entering actor().');
  const made = await prepare(t, '2. the link for the actor is stored');
  if (!made) {
    log.debug('Leaving actor().');
    return Promise.resolve();
  }
  const work = submit(made.mail, made.token, 'ada wrote this', 'uid=ada')
    .then(function (prefix) {
      expect(t, prefix, ACTOR_CODE, ACTOR_TEXT,
        '2. a prefix of the DN is not the addressee');
      return submit(made.mail, made.token, 'ada wrote this',
        DN + ',dc=com');
    }).then(function (longer) {
      expect(t, longer, ACTOR_CODE, ACTOR_TEXT,
        '2. a longer DN is not the addressee');
      return submit(made.mail, made.token, 'missing', DN);
    }).then(function (ok) {
      t.check(ok && ok.ok === true && ok.text === 'missing',
        '2. the addressee submit was not spent, and the text is kept',
        JSON.stringify(ok));
      log.debug('Leaving actor().');
    });
  log.debug('Leaving actor(). Pending.');
  return work;
}

async function expiry(t) {
  log.debug('Entering expiry().');
  const made = await prepare(t, '3. the link that will expire is stored');
  if (!made) {
    log.debug('Leaving expiry().');
    return Promise.resolve();
  }
  made.box.at = START + FIFTEEN_MINUTES;
  const work = submit(made.mail, made.token, 'too late', DN)
    .then(function (late) {
      expect(t, late, EXPIRED_CODE, EXPIRED_TEXT,
        '3. a link at its expiry is refused');
      made.box.at = START + FIFTEEN_MINUTES - 1;
      return submit(made.mail, made.token, 'still in time', DN);
    }).then(function (ok) {
      t.check(ok && ok.ok === true && ok.text === 'still in time',
        '3. the expired submit did not spend the link',
        JSON.stringify(ok));
      log.debug('Leaving expiry().');
    });
  log.debug('Leaving expiry(). Pending.');
  return work;
}

async function parallel(t) {
  log.debug('Entering parallel().');
  const made = await prepare(t, '4. the link for two submits is stored');
  if (!made) {
    log.debug('Leaving parallel().');
    return Promise.resolve();
  }
  const alpha = 'PARALLEL-TEXT-ALPHA';
  const beta = 'PARALLEL-TEXT-BETA';
  const work = Promise.all([
    submit(made.mail, made.token, alpha, DN),
    submit(made.mail, made.token, beta, DN)
  ]).then(function (both) {
    const oks = both.filter(function (one) {
      return one && one.ok === true;
    });
    const nos = both.filter(function (one) {
      return !one || one.ok !== true;
    });
    const won = oks[0];
    const lost = nos[0];
    t.check(oks.length === 1 && nos.length === 1 && won &&
      (won.text === alpha || won.text === beta) &&
      codeOf(lost) === SPENT && lost.errors &&
      lost.errors[0] === SPENT_TEXT && clean(won) && clean(lost),
      '4. two submits at once produce one success',
      JSON.stringify(both));
    const row = made.mail.stored({ offerId: made.offerId });
    t.check(row && !contains(row, alpha) && !contains(row, beta),
      '4. neither submit text was stored on the link',
      JSON.stringify(row));
    log.debug('Leaving parallel().');
  });
  log.debug('Leaving parallel(). Pending.');
  return work;
}

function capacity(t) {
  log.debug('Entering capacity().');
  const box = { at: START };
  const mail = open(box, 2);
  const first = mail.offer(body({ agentId: 'cap-a' }));
  const second = mail.offer(body({ agentId: 'cap-b' }));
  t.check(first && first.ok === true && second && second.ok === true,
    '5. two live links fill a cap of two',
    JSON.stringify([first, second]));
  const third = mail.offer(body({ agentId: 'cap-c' }));
  expect(t, third, FULL, FULL_TEXT,
    '5. a third live link is refused');
  box.at = START + FIFTEEN_MINUTES;
  const next = mail.offer(body({ agentId: 'cap-d' }));
  t.check(next && next.ok === true &&
    next.expiresAt === box.at + FIFTEEN_MINUTES,
    '5. expired links are dropped so the next offer fits',
    JSON.stringify(next));
  log.debug('Leaving capacity().');
}

function refusedOffer(t, fields, code, sentence, what) {
  log.debug('Entering refusedOffer().');
  const box = { at: START };
  const mail = open(box, 1);
  const refused = mail.offer(fields);
  expect(t, refused, code, sentence, what);
  const offered = mail.offer(body());
  t.check(offered && offered.ok === true,
    what + ' did not fill the list', JSON.stringify(offered));
  log.debug('Leaving refusedOffer().');
}

function inputs(t) {
  log.debug('Entering inputs().');
  const noDigest = body();
  delete noDigest.digest;
  refusedOffer(t, noDigest, DIGEST_CODE, NAME_DIGEST,
    '6. a missing digest is refused');
  refusedOffer(t, body({ digest: '   ' }), DIGEST_CODE, NAME_DIGEST,
    '6. a blank digest is refused');
  refusedOffer(t, body({ digest: 'abcd' }), DIGEST_CODE, NAME_DIGEST,
    '6. a digest that is not SHA-256 hex is refused');
  const upper = open({ at: START });
  const offered = upper.offer(body({ digest: DIGEST.toUpperCase() }));
  const held = offered && offered.ok === true ?
    upper.stored({ offerId: offered.offerId }) : null;
  t.check(held && held.ok === true && held.link.digest === DIGEST,
    '6. an uppercase digest is stored in lowercase',
    JSON.stringify(held));
  const noAgent = body();
  delete noAgent.agentId;
  refusedOffer(t, noAgent, AGENT, NAME_AGENT,
    '7. a missing agent is refused');
  const noDn = body();
  delete noDn.addresseeDn;
  refusedOffer(t, noDn, ADDRESSEE, NAME_ADDRESSEE,
    '7. a missing addressee is refused');
  const noRealm = body();
  delete noRealm.realm;
  refusedOffer(t, noRealm, 'STS-AGENT-0274', NAME_REALM,
    '7. a missing realm is refused');
  refusedOffer(t, body({ email: 'ada@example.com' }), ADDRESS_CODE,
    ADDRESS, '8. an email on the body is refused');
  refusedOffer(t, body({ email: '' }), ADDRESS_CODE, ADDRESS,
    '8. an empty email field is still an address');
  refusedOffer(t, body({ address: 'ada@example.com' }), ADDRESS_CODE,
    ADDRESS, '8. an address on the body is refused');
  refusedOffer(t, body({ to: 'ada@example.com' }), ADDRESS_CODE,
    ADDRESS, '8. a to field on the body is refused');
  refusedOffer(t, body({ addresseeRole: 'sponsor' }), ROLE, BAD_ROLE,
    '9. a sponsor is not a link addressee');
  refusedOffer(t, body({ addresseeRole: 'delegator' }), ROLE, BAD_ROLE,
    '9. a delegator is not a link addressee');
  refusedOffer(t, body({ addresseeRole: 'admin' }), ROLE, BAD_ROLE,
    '9. admin is not administrator');
  refusedOffer(t, body({ addresseeRole: '' }), ROLE, BAD_ROLE,
    '9. a blank role is refused');
  log.debug('Leaving inputs().');
}

function roles(t) {
  log.debug('Entering roles().');
  const allowed = ['owner', 'operator', 'administrator'];
  let chain = Promise.resolve();
  allowed.forEach(function (role) {
    chain = chain.then(async function () {
      const box = { at: START };
      const mail = open(box);
      const offered = mail.offer(body({ addresseeRole: role }));
      t.check(offered && offered.ok === true,
        '10. ' + role + ' may be offered a link',
        JSON.stringify(offered));
      if (!offered || offered.ok !== true) {
        return null;
      }
      const revealed = await mail.reveal({ offerId: offered.offerId });
      if (!revealed || revealed.ok !== true) {
        t.check(false, '10. ' + role + ' token',
          JSON.stringify(revealed));
        return null;
      }
      return submit(mail, revealed.token, role + ' wrote this', DN)
        .then(function (result) {
          t.check(result && result.ok === true &&
            result.addresseeRole === role &&
            result.text === role + ' wrote this',
            '10. ' + role + ' submits the text',
            JSON.stringify(result));
        });
    });
  });
  log.debug('Leaving roles(). Pending.');
  return chain;
}

async function textAndToken(t) {
  log.debug('Entering textAndToken().');
  const made = await prepare(t, '11. the link for a bad submit is stored');
  if (!made) {
    log.debug('Leaving textAndToken().');
    return Promise.resolve();
  }
  const Type = links.constructor;
  const huge = 'x'.repeat(Type.TEXT_MAX + 1);
  const work = submit(made.mail, made.token, '   ', DN)
    .then(function (blank) {
      expect(t, blank, TEXT_CODE, NAME_TEXT,
        '11. a blank text is refused');
      return submit(made.mail, made.token, huge, DN);
    }).then(function (long) {
      expect(t, long, TEXT_CODE, LONG_TEXT,
        '11. a text over the cap is refused');
      return submit(made.mail, '', 'someone wrote this', DN);
    }).then(function (noToken) {
      expect(t, noToken, TOKEN, NAME_TOKEN,
        '11. a missing token is refused');
      return made.mail.submit({
        text: 'someone wrote this',
        caller: callerOf(DN)
      });
    }).then(function (absent) {
      expect(t, absent, TOKEN, NAME_TOKEN,
        '11. a submit with no token field is refused');
      return submit(made.mail, 'not-a-link', 'someone wrote this', DN);
    }).then(function (unknown) {
      expect(t, unknown, UNKNOWN, UNKNOWN_TEXT,
        '11. an unknown token is refused');
      return submit(made.mail, made.token, 'someone wrote this', DN);
    }).then(function (ok) {
      t.check(ok && ok.ok === true &&
        ok.text === 'someone wrote this',
        '11. the refused submits did not spend the link',
        JSON.stringify(ok));
      log.debug('Leaving textAndToken().');
    });
  log.debug('Leaving textAndToken(). Pending.');
  return work;
}

async function mailed(t) {
  log.debug('Entering mailed().');
  const Type = links.constructor;
  const box = { at: START };
  const sent = [];
  const lines = [];
  const planned = ['raw-token-once', 'offer-id-once'];
  let accept = false;
  const deps = Type.defaultDeps();
  deps.links = Type.localStore();
  const real = deps.crypto;
  deps.now = function () {
    return box.at;
  };
  deps.cap = 1;
  deps.log = {
    debug: function (message) {
      lines.push(String(message));
    },
    warn: function (message) {
      lines.push(String(message));
    }
  };
  deps.crypto = {
    digest: function (algorithm, data, encoding) {
      return real.digest(algorithm, data, encoding);
    },
    randomToken: function (bits) {
      if (planned.length) {
        return planned.shift();
      }
      return real.randomToken(bits);
    }
  };
  deps.mail = {
    send: function (req) {
      sent.push(req);
      if (!accept) {
        return { ok: false, queued: [], refused: [{}] };
      }
      return { ok: true, queued: [{}], refused: [] };
    }
  };
  const mail = new Type(deps);
  const refused = mail.offer(body());
  expect(t, refused, MAILED, NOT_MAILED,
    '12. a refused send refuses the offer');
  const revealed = await mail.reveal({ offerId: 'offer-id-once' });
  expect(t, revealed, REVEAL, NO_TOKEN,
    '12. a refused send leaves no token to reveal');
  const gone = mail.stored({ offerId: 'offer-id-once' });
  expect(t, gone, UNKNOWN, UNKNOWN_TEXT,
    '12. a refused send leaves no link');
  const first = sent[0] || {};
  const link = first.links && first.links.link;
  t.check(sent.length === 1 && first.username === 'ada' &&
    first.username !== DN && first.template === 'agent-evidence-link' &&
    !first.address && !first.email && !first.to &&
    typeof link === 'string' && link.charAt(0) === '/' &&
    link.indexOf('://') < 0 &&
    link.indexOf(encodeURIComponent('raw-token-once')) >= 0 &&
    first.values && first.values.username === 'ada' &&
    first.values.expiresMinutes === '15' &&
    first.values.role && first.values.role.i18n ===
      'mailValues.agent.role' && first.values.role.params.role ===
      body().addresseeRole &&
    JSON.stringify(first.values).indexOf('raw-token-once') < 0 &&
    lines.join('\n').indexOf('raw-token-once') < 0,
    '12. send is given the directory username and a path',
    JSON.stringify({ username: first.username, template: first.template,
      link: link }));
  accept = true;
  const again = mail.offer(body());
  t.check(again && again.ok === true,
    '12. the refused offer did not fill the list',
    JSON.stringify(again));
  const throwLines = [];
  const throwPlan = ['raw-token-throw', 'offer-throw'];
  const throwing = Type.defaultDeps();
  throwing.links = Type.localStore();
  const throwCrypto = throwing.crypto;
  throwing.now = function () {
    return START;
  };
  throwing.log = {
    debug: function (message) {
      throwLines.push(String(message));
    },
    warn: function (message) {
      throwLines.push(String(message));
    }
  };
  throwing.crypto = {
    digest: function (algorithm, data, encoding) {
      return throwCrypto.digest(algorithm, data, encoding);
    },
    randomToken: function (bits) {
      if (throwPlan.length) {
        return throwPlan.shift();
      }
      return throwCrypto.randomToken(bits);
    }
  };
  throwing.mail = {
    send: function (_req) {
      throw new Error('relay down');
    }
  };
  const boom = new Type(throwing);
  const threw = boom.offer(body());
  expect(t, threw, MAILED, NOT_MAILED,
    '12. a throw from send refuses the offer');
  const hidden = await boom.reveal({ offerId: 'offer-throw' });
  expect(t, hidden, REVEAL, NO_TOKEN,
    '12. a throw from send leaves no token to reveal');
  const joined = throwLines.join('\n');
  t.check(joined.indexOf('Caught in AgentEvidenceMail.deliver():') >= 0 &&
    joined.indexOf('raw-token-throw') < 0,
    '12. the throw is logged and the token is not',
    'logged=' + (joined.indexOf('Caught in') >= 0));
  const addressed = [];
  const attack = 'attacker@example.com';
  const named = open({ at: START }, null, {
    mail: {
      send: function (req) {
        addressed.push(req && req.username);
        return { ok: true, queued: [{}], refused: [] };
      }
    }
  });
  const blocked = named.offer(body({
    to: attack,
    email: attack,
    address: 'other@example.com'
  }));
  expect(t, blocked, ADDRESS_CODE, ADDRESS,
    '12. a caller-supplied address is refused');
  const posted = named.offer(body());
  t.check(blocked && blocked.ok === false && posted &&
    posted.ok === true && addressed.length === 1 &&
    addressed[0] === 'ada' && addressed.indexOf(attack) < 0 &&
    addressed.indexOf('other@example.com') < 0 &&
    addressed.indexOf(DN) < 0,
    '12. a caller-supplied address is not the recipient',
    JSON.stringify(addressed));
  const quiet = [];
  const skipped = open({ at: START }, null, {
    mail: {
      send: function (req) {
        quiet.push(req && req.username);
        return { ok: true, queued: [{}], refused: [] };
      }
    }
  });
  const noUid = skipped.offer(body({
    addresseeDn: 'cn=ada,ou=people,dc=example'
  }));
  expect(t, noUid, ADDRESSEE, NOT_MAILED,
    '12. a distinguished name with no uid is refused');
  t.check(noUid && noUid.ok === false && quiet.length === 0,
    '12. a distinguished name with no uid is not mailed',
    JSON.stringify(quiet));
  log.debug('Leaving mailed().');
}

// Two processes: two instances over one set of rows. The claim is the
// real one, which every process shares.
async function nodes(t) {
  log.debug('Entering nodes().');
  const shared = links.constructor.localStore();
  const box = { at: START };
  const sent = [];
  const patch = { links: shared, mail: { send: function (req) {
    sent.push(req);
    return { ok: true, queued: [{}], refused: [] };
  } } };
  const one = open(box, null, patch);
  const two = open(box, null, patch);
  const offered = one.offer(body());
  const url = (sent[0] && sent[0].links && sent[0].links.link) || '';
  const token = decodeURIComponent(url.slice(url.lastIndexOf('=') + 1));
  t.check(offered.ok === true && token.length > 20 &&
    two.agentOfToken(token) === AGENT_ID,
    '13. the mailed token opens the link in the other process',
    'length=' + token.length);
  const both = await Promise.all([
    one.reveal({ offerId: offered.offerId }),
    two.reveal({ offerId: offered.offerId })]);
  const won = both.filter(function (answer) {
    return answer.ok === true;
  });
  t.check(won.length === 1, '13. two processes reveal one token',
    'revealed=' + won.length);
  const first = await submit(two, token, SUBMIT_TEXT, DN);
  t.check(first.ok === true, '13. the other process takes the submit',
    JSON.stringify(first));
  const second = await submit(one, won.length ? won[0].token : token,
    SUBMIT_TEXT, DN);
  expect(t, second, SPENT, SPENT_TEXT,
    '13. the revealed token is the same link, already spent');
  log.debug('Leaving nodes().');
}

function run(t) {
  log.debug('Entering run().');
  const done = happy(t).then(function () {
    return actor(t);
  }).then(function () {
    return expiry(t);
  }).then(function () {
    return parallel(t);
  }).then(function () {
    capacity(t);
    inputs(t);
    return mailed(t);
  }).then(function () {
    return nodes(t);
  }).then(function () {
    return roles(t);
  }).then(function () {
    return textAndToken(t);
  }).then(function () {
    log.debug('Leaving run().');
  });
  log.debug('Leaving run(). Pending.');
  return done;
}

module.exports = {
  name: 'agent-evidence-mail',
  describe: 'Workload-evidence link (#3028): hashed token, ' +
    'server expiry, one submit',
  run: run
};
