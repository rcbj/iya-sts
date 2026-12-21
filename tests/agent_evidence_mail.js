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
// one.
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

const START = 1700000000000;
const FIFTEEN_MINUTES = 15 * 60 * 1000;
const AGENT_ID = 'agent-evidence-1';
const REALM = 'evidence-mail';
const DN = 'cn=ada,ou=people,dc=example';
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

function open(box, cap) {
  log.debug('Entering open().');
  const Type = links.constructor;
  const deps = Type.defaultDeps();
  deps.now = function () {
    return box.at;
  };
  if (cap) {
    deps.cap = cap;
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

function prepare(t, what) {
  log.debug('Entering prepare().');
  const box = { at: START };
  const mail = open(box);
  const offered = mail.offer(body());
  if (!offered || offered.ok !== true) {
    t.check(false, what, JSON.stringify(offered));
    log.debug('Leaving prepare(). Not offered.');
    return null;
  }
  const revealed = mail.reveal({ offerId: offered.offerId });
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

function submit(mail, token, text, actorDn) {
  log.debug('Entering submit().');
  const pending = mail.submit({
    token: token,
    text: text,
    actorDn: actorDn
  });
  log.debug('Leaving submit().');
  return pending;
}

function happy(t) {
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
  const revealed = mail.reveal({ offerId: offered.offerId });
  t.check(revealed && revealed.ok === true && revealed.token &&
    !contains(offered, revealed.token) && !contains(held, revealed.token),
    '1. reveal returns the token, which was not stored',
    JSON.stringify(revealed));
  if (!revealed || revealed.ok !== true) {
    log.debug('Leaving happy(). Not revealed.');
    return Promise.resolve();
  }
  const again = mail.reveal({ offerId: offered.offerId });
  expect(t, again, REVEAL, NO_TOKEN,
    '1. a second reveal has no token');
  const after = mail.stored({ offerId: offered.offerId });
  t.equal(after && after.link && after.link.tokenHash,
    sha256(revealed.token),
    '1. the row keeps the hash of the token');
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
        value: sha256(revealed.token),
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

function actor(t) {
  log.debug('Entering actor().');
  const made = prepare(t, '2. the link for the actor is stored');
  if (!made) {
    log.debug('Leaving actor().');
    return Promise.resolve();
  }
  const work = submit(made.mail, made.token, 'ada wrote this', 'cn=ada')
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

function expiry(t) {
  log.debug('Entering expiry().');
  const made = prepare(t, '3. the link that will expire is stored');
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

function parallel(t) {
  log.debug('Entering parallel().');
  const made = prepare(t, '4. the link for two submits is stored');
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
    chain = chain.then(function () {
      const box = { at: START };
      const mail = open(box);
      const offered = mail.offer(body({ addresseeRole: role }));
      t.check(offered && offered.ok === true,
        '10. ' + role + ' may be offered a link',
        JSON.stringify(offered));
      if (!offered || offered.ok !== true) {
        return null;
      }
      const revealed = mail.reveal({ offerId: offered.offerId });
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

function textAndToken(t) {
  log.debug('Entering textAndToken().');
  const made = prepare(t, '11. the link for a bad submit is stored');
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
        actorDn: DN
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
