// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_routes.js
//
// ===========================================================================
// THE WORKLOAD-EVIDENCE LINK'S HTTP DOOR (#3028, section 18).
//
// The three operations are called on the module's ROUTES. Nothing
// here mounts them, and nothing is mailed. An address on the offer
// is refused or absent from the answer. Reveal returns the token
// once. Submit records the text the body sent, and a second submit
// is refused. A presented token without admin:write is 403 unless
// that subject is the named agent's owner or an operator. No
// Authorization header is the development open API. Reveal and
// submit make that same check. A token with only admin:read that
// names the offer is 403, and the link is still there for a request
// that presents no token.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const api = require('../mgmt-api/agent_evidence_api');
const mail = require('../common/mail');

const log = require('bunyan').createLogger({
  name: 'agent-evidence-routes',
  level: process.env.LOG_LEVEL || 'info'
});

const OFFER = '/admin-api/agent-evidence/offer';
const REVEAL = '/admin-api/agent-evidence/reveal';
const SUBMIT = '/admin-api/agent-evidence/submit';

const ADDRESS = 'The address is not taken from the request.';
const NO_TOKEN = 'That workload-evidence link has no token to reveal.';
const NAME_TEXT = 'Submit the evidence text.';
const SPENT_TEXT = 'That workload-evidence link was already used.';
const NEEDS_WRITE = 'This operation needs admin:write.';

const ADDRESS_CODE = 'STS-AGENT-0264';
const REVEAL_CODE = 'STS-AGENT-0266';
const TEXT_CODE = 'STS-AGENT-0271';
const SPENT = 'STS-AGENT-0272';
const WRITE_CODE = 'STS-AGENT-0071';

const REALM = 'evidence-routes';
const DN = 'uid=ada-evidence,ou=users,dc=example';
const TEXT = 'SUBMIT-TEXT-THE-PERSON-WROTE';
const STORED = 'OFFER-TEXT-MUST-NOT-BE-STORED';
const MAILBOX = 'ada-evidence@example.test';
const DIGEST = nodeCrypto.createHash('sha256')
  .update('workload-evidence-door', 'utf8').digest('hex');

function codeOf(res) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(res);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(text) {
  log.debug('Entering clean().');
  const ok = String(text || '').indexOf('STS-') < 0;
  log.debug('Leaving clean().');
  return ok;
}

function response() {
  log.debug('Entering response().');
  const res = {
    locals: {},
    statusCode: 0,
    body: '',
    headers: {},
    status: function (n) {
      res.statusCode = n;
      return res;
    },
    type: function () {
      return res;
    },
    set: function (name, value) {
      res.headers[String(name).toLowerCase()] = value;
      return res;
    },
    send: function (text) {
      res.body = text;
      return res;
    }
  };
  log.debug('Leaving response().');
  return res;
}

function jsonOf(res) {
  log.debug('Entering jsonOf().');
  let parsed = null;
  try {
    parsed = JSON.parse(res.body || '');
  } catch (e) {
    // An empty or broken body is a failed answer, not a thrown test.
    log.debug('Caught in jsonOf(): ' + ((e && e.message) || e));
    parsed = null;
  }
  log.debug('Leaving jsonOf().');
  return parsed;
}

function sentence(body) {
  log.debug('Entering sentence().');
  const errors = body && body.errors;
  const text = errors && errors.length === 1 ? errors[0] : '';
  log.debug('Leaving sentence().');
  return text;
}

function uncached(res) {
  log.debug('Entering uncached().');
  const value = res.headers && res.headers['cache-control'];
  log.debug('Leaving uncached().');
  return value === 'no-store';
}

function echoed(res, token) {
  log.debug('Entering echoed().');
  const found = !!token && String(res.body || '').indexOf(token) >= 0;
  log.debug('Leaving echoed().');
  return found;
}

function handler(method, path) {
  log.debug('Entering handler().');
  const routes = api.ROUTES || [];
  let found = null;
  routes.forEach(function (row) {
    if (row && row.method === method && row.path === path &&
        typeof row.handler === 'function') {
      found = row.handler;
    }
  });
  log.debug('Leaving handler().');
  return found;
}

function routesReady(t) {
  log.debug('Entering routesReady().');
  const offer = handler('POST', OFFER);
  const reveal = handler('POST', REVEAL);
  const submit = handler('POST', SUBMIT);
  t.check(typeof offer === 'function' &&
    typeof reveal === 'function' &&
    typeof submit === 'function',
    'the three operations answer on their paths',
    'offer=' + typeof offer);
  const ready = typeof offer === 'function' &&
    typeof reveal === 'function' &&
    typeof submit === 'function';
  log.debug('Leaving routesReady().');
  return ready;
}

function fields(over) {
  log.debug('Entering fields().');
  const out = Object.assign({
    agentId: 'agent-evidence-door',
    digest: DIGEST,
    addresseeDn: DN,
    addresseeRole: 'owner',
    realm: REALM
  }, over || {});
  log.debug('Leaving fields().');
  return out;
}

function post(path, payload, res, headers) {
  log.debug('Entering post().');
  const fn = handler('POST', path);
  if (typeof fn !== 'function') {
    log.debug('Leaving post(). No handler.');
    return Promise.resolve();
  }
  const sent = Object.assign({
    'content-type': 'application/json'
  }, headers || {});
  let work = null;
  try {
    work = fn({
      headers: sent,
      body: JSON.stringify(payload || {})
    }, res);
  } catch (e) {
    // A throw is not an answer. The assertion reads the empty body.
    log.debug('Caught in post(): ' + ((e && e.message) || e));
    log.debug('Leaving post(). Threw.');
    return Promise.resolve();
  }
  log.debug('Leaving post().');
  return Promise.resolve(work);
}

function minted(scope) {
  log.debug('Entering minted().');
  let token = '';
  try {
    const oauth2 = require('../oauth-oidc/oauth2');
    token = String(oauth2.accessToken('https://agents.example', {
      client_id: 'sts-api-client',
      sub: 'sts-api-client',
      grant: 'client_credentials',
      scope: scope
    }) || '');
  } catch (e) {
    // No token is a failed precondition. It is not the open API.
    log.debug('Caught in minted(): ' + ((e && e.message) || e));
    token = '';
  }
  log.debug('Leaving minted().');
  return token;
}

function address(t) {
  log.debug('Entering address().');
  const res = response();
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-address',
    address: MAILBOX,
    email: MAILBOX
  }), res).then(function () {
    const body = jsonOf(res);
    const text = String(res.body || '');
    const refused = res.statusCode === 400 && body &&
      body.ok === false && sentence(body) === ADDRESS &&
      codeOf(res) === ADDRESS_CODE;
    const ignored = res.statusCode === 200 && body &&
      body.ok === true;
    t.check((refused || ignored) && clean(text) &&
      text.indexOf(MAILBOX) < 0 && uncached(res),
      'an address on the body is refused or left out of the answer',
      'status=' + res.statusCode);
    log.debug('Leaving address().');
  });
  log.debug('Leaving address(). Pending.');
  return work;
}

function revealed(t) {
  log.debug('Entering revealed().');
  const offered = response();
  const once = response();
  const again = response();
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-reveal'
  }), offered).then(function () {
    const body = jsonOf(offered);
    const id = body && body.offerId;
    t.check(offered.statusCode === 200 && body && body.ok === true &&
      !!id && typeof body.expiresAt === 'number' &&
      !Object.prototype.hasOwnProperty.call(body, 'token') &&
      clean(offered.body) && uncached(offered),
      'an offer with no address and no token is stored',
      'status=' + offered.statusCode);
    if (!id) {
      return null;
    }
    return post(REVEAL, { offerId: id }, once);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(once);
    const token = body && typeof body.token === 'string' ?
      body.token : '';
    const back = token && offered.body.indexOf(token) >= 0;
    t.check(once.statusCode === 200 && body && body.ok === true &&
      token.length > 0 && back === false && clean(once.body) &&
      uncached(once),
      'reveal returns the token once, and the offer did not',
      'len=' + token.length + ' echoed=' + back);
    if (!token) {
      return null;
    }
    return post(REVEAL, { offerId: jsonOf(offered).offerId }, again)
      .then(function () {
        return token;
      });
  }).then(function (token) {
    if (token === null) {
      log.debug('Leaving revealed(). Stopped.');
      return;
    }
    const body = jsonOf(again);
    const back = echoed(again, token);
    t.check(again.statusCode === 400 && body && body.ok === false &&
      sentence(body) === NO_TOKEN && codeOf(again) === REVEAL_CODE &&
      back === false && clean(again.body) && uncached(again),
      'a second reveal does not return the token',
      'echoed=' + back);
    log.debug('Leaving revealed().');
  });
  log.debug('Leaving revealed(). Pending.');
  return work;
}

function submitted(t) {
  log.debug('Entering submitted().');
  const offered = response();
  const once = response();
  const missing = response();
  const done = response();
  const again = response();
  let token = '';
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-submit'
  }), offered).then(function () {
    const body = jsonOf(offered);
    const id = body && body.offerId;
    t.check(offered.statusCode === 200 && body && body.ok === true &&
      !!id && uncached(offered),
      'a submit starts from an offer',
      'status=' + offered.statusCode);
    if (!id) {
      return null;
    }
    return post(REVEAL, { offerId: id }, once);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(once);
    token = body && typeof body.token === 'string' ? body.token : '';
    t.check(once.statusCode === 200 && token.length > 0,
      'the submit uses the revealed token',
      'len=' + token.length);
    if (!token) {
      return null;
    }
    return post(SUBMIT, {
      token: token,
      digest: DIGEST,
      attestation: STORED,
      actorDn: DN
    }, missing);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(missing);
    const back = echoed(missing, token);
    t.check(missing.statusCode === 400 && body &&
      body.ok === false && sentence(body) === NAME_TEXT &&
      codeOf(missing) === TEXT_CODE && clean(missing.body) &&
      back === false && uncached(missing),
      'a submit with no text is refused and copies nothing stored',
      'status=' + missing.statusCode + ' echoed=' + back);
    return post(SUBMIT, {
      token: token,
      text: TEXT,
      actorDn: DN
    }, done);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(done);
    const back = echoed(done, token);
    t.check(done.statusCode === 200 && body && body.ok === true &&
      body.text === TEXT && body.digest === DIGEST &&
      body.text !== DIGEST && clean(done.body) &&
      back === false && uncached(done),
      'the recorded text is the text the person submitted',
      'status=' + done.statusCode + ' echoed=' + back);
    return post(SUBMIT, {
      token: token,
      text: TEXT,
      actorDn: DN
    }, again);
  }).then(function (step) {
    if (step === null) {
      log.debug('Leaving submitted(). Stopped.');
      return;
    }
    const body = jsonOf(again);
    const back = echoed(again, token);
    t.check(again.statusCode === 400 && body &&
      body.ok === false && sentence(body) === SPENT_TEXT &&
      codeOf(again) === SPENT && clean(again.body) &&
      back === false && uncached(again),
      'a second submit is refused',
      'echoed=' + back);
    log.debug('Leaving submitted().');
  });
  log.debug('Leaving submitted(). Pending.');
  return work;
}

function scopeList(t) {
  log.debug('Entering scopeList().');
  const stranger = response();
  stranger.locals.apiCaller = {
    name: 'not-an-owner',
    kind: 'person',
    scopes: ['admin:read']
  };
  const writer = response();
  writer.locals.apiCaller = {
    name: 'not-an-owner',
    kind: 'person',
    scopes: ['admin:write']
  };
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-stranger',
    addresseeRole: 'operator'
  }), stranger).then(function () {
    const body = jsonOf(stranger);
    t.check(stranger.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(stranger) === WRITE_CODE && clean(stranger.body) &&
      uncached(stranger),
      'a scope list without admin:write is 403 for a stranger',
      'status=' + stranger.statusCode);
    return post(OFFER, fields({
      agentId: 'agent-evidence-writer'
    }), writer);
  }).then(function () {
    const body = jsonOf(writer);
    t.check(writer.statusCode !== 403 && writer.statusCode === 200 &&
      body && body.ok === true && clean(writer.body) &&
      uncached(writer),
      'admin:write offers the link',
      'status=' + writer.statusCode);
    log.debug('Leaving scopeList().');
  });
  log.debug('Leaving scopeList(). Pending.');
  return work;
}

function bearer(t) {
  log.debug('Entering bearer().');
  const weak = minted('admin:read');
  const parts = weak.split('.').length;
  t.check(parts === 3,
    'a token without admin:write was minted',
    'parts=' + parts);
  if (parts !== 3) {
    log.debug('Leaving bearer(). Not a token.');
    return Promise.resolve();
  }
  const read = response();
  const garbage = response();
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-bearer'
  }), read, {
    authorization: 'Bearer ' + weak
  }).then(function () {
    const body = jsonOf(read);
    t.check(read.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(read) === WRITE_CODE && clean(read.body) &&
      uncached(read),
      'a bearer token without admin:write is 403',
      'status=' + read.statusCode);
    return post(OFFER, fields({
      agentId: 'agent-evidence-garbage'
    }), garbage, {
      authorization: 'Bearer not-a-token'
    });
  }).then(function () {
    const body = jsonOf(garbage);
    t.check(garbage.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(garbage) === WRITE_CODE && clean(garbage.body) &&
      uncached(garbage),
      'a bearer token that does not verify is 403',
      'status=' + garbage.statusCode);
    log.debug('Leaving bearer().');
  });
  log.debug('Leaving bearer(). Pending.');
  return work;
}

function userOf(ldap, name, given) {
  log.debug('Entering userOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: given,
    sn: 'Evidence',
    mail: name + '@example.test',
    cn: given + ' Evidence'
  } });
  log.debug('Leaving userOf().');
  return made;
}

function heldOffer(id, res) {
  log.debug('Entering heldOffer().');
  const work = post(OFFER, fields({ agentId: id }), res);
  log.debug('Leaving heldOffer().');
  return work;
}

function holders(t) {
  log.debug('Entering holders().');
  let ldap = null;
  let agents = null;
  try {
    ldap = require('../ldap/ldap_server');
    agents = require('../common/agents');
  } catch (e) {
    // The directory is the register the door asks. Without it the
    // owner exception cannot be shown, and the check fails closed.
    log.debug('Caught in holders(): ' + ((e && e.message) || e));
    t.check(false, 'the directory loaded',
      String((e && e.message) || e));
    log.debug('Leaving holders().');
    return Promise.resolve();
  }
  const stamp = nodeCrypto.randomBytes(3).toString('hex');
  const owner = 'ev-own-' + stamp;
  const sponsor = 'ev-spon-' + stamp;
  const operator = 'ev-op-' + stamp;
  const madeOwner = userOf(ldap, owner, 'Own');
  const madeSponsor = userOf(ldap, sponsor, 'Sponsor');
  const madeOperator = userOf(ldap, operator, 'Operator');
  if (!madeOwner || madeOwner.ok === false ||
      !madeSponsor || madeSponsor.ok === false ||
      !madeOperator || madeOperator.ok === false) {
    t.check(false, 'the owner, sponsor and operator exist',
      'owner=' + (madeOwner && madeOwner.ok));
    log.debug('Leaving holders(). No people.');
    return Promise.resolve();
  }
  const created = agents.act('create', {
    owner: owner,
    sponsor: sponsor,
    operators: [operator],
    purpose: 'evidence door ' + stamp
  }, 'the-admin');
  const id = created && created.agent && created.agent.id;
  if (!created || created.ok !== true || !id) {
    t.check(false, 'the agent was registered for its owner',
      'ok=' + (created && created.ok));
    log.debug('Leaving holders(). Not registered.');
    return Promise.resolve();
  }
  const ownerRes = response();
  ownerRes.locals.apiCaller = {
    name: owner, kind: 'person', scopes: ['admin:read']
  };
  const opRes = response();
  opRes.locals.apiCaller = {
    name: operator, kind: 'person', scopes: ['admin:read']
  };
  const sponsorRes = response();
  sponsorRes.locals.apiCaller = {
    name: sponsor, kind: 'person', scopes: ['admin:read']
  };
  const work = heldOffer(id, ownerRes).then(function () {
    const body = jsonOf(ownerRes);
    t.check(ownerRes.statusCode !== 403 &&
      ownerRes.statusCode === 200 && body && body.ok === true &&
      clean(ownerRes.body) && uncached(ownerRes),
      'the owner offers without admin:write',
      'status=' + ownerRes.statusCode);
    return heldOffer(id, opRes);
  }).then(function () {
    const body = jsonOf(opRes);
    t.check(opRes.statusCode !== 403 && opRes.statusCode === 200 &&
      body && body.ok === true && clean(opRes.body) &&
      uncached(opRes),
      'an operator offers without admin:write',
      'status=' + opRes.statusCode);
    return heldOffer(id, sponsorRes);
  }).then(function () {
    const body = jsonOf(sponsorRes);
    t.check(sponsorRes.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(sponsorRes) === WRITE_CODE &&
      clean(sponsorRes.body) && uncached(sponsorRes),
      'the sponsor is not an owner or an operator',
      'status=' + sponsorRes.statusCode);
    log.debug('Leaving holders().');
  });
  log.debug('Leaving holders(). Pending.');
  return work;
}

function readOnly(t) {
  log.debug('Entering readOnly().');
  const weak = minted('admin:read');
  const parts = weak.split('.').length;
  t.check(parts === 3,
    'a read token was minted for the reveal',
    'parts=' + parts);
  if (parts !== 3) {
    log.debug('Leaving readOnly(). Not a token.');
    return Promise.resolve();
  }
  const offered = response();
  const refusedReveal = response();
  const refusedSubmit = response();
  const once = response();
  const done = response();
  let id = '';
  let token = '';
  const headers = { authorization: 'Bearer ' + weak };
  const work = post(OFFER, fields({
    agentId: 'agent-evidence-read'
  }), offered).then(function () {
    const body = jsonOf(offered);
    id = body && body.offerId ? String(body.offerId) : '';
    t.check(offered.statusCode === 200 && body && body.ok === true &&
      !!id && uncached(offered),
      'the read-token offer is stored before anyone reveals it',
      'status=' + offered.statusCode);
    if (!id) {
      return null;
    }
    return post(REVEAL, { offerId: id }, refusedReveal, headers);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(refusedReveal);
    const text = String(refusedReveal.body || '');
    t.check(refusedReveal.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(refusedReveal) === WRITE_CODE &&
      !Object.prototype.hasOwnProperty.call(body, 'token') &&
      clean(text) && uncached(refusedReveal),
      'a read token that names the offer does not reveal it',
      'status=' + refusedReveal.statusCode);
    return post(SUBMIT, {
      offerId: id,
      token: 'not-the-link',
      text: TEXT,
      actorDn: DN
    }, refusedSubmit, headers);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(refusedSubmit);
    t.check(refusedSubmit.statusCode === 403 && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(refusedSubmit) === WRITE_CODE &&
      clean(refusedSubmit.body) && uncached(refusedSubmit),
      'a read token that names the offer does not submit it',
      'status=' + refusedSubmit.statusCode);
    return post(REVEAL, { offerId: id }, once);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(once);
    token = body && typeof body.token === 'string' ? body.token : '';
    const leaked = !!token &&
      String(refusedReveal.body || '').indexOf(token) >= 0;
    t.check(once.statusCode === 200 && body && body.ok === true &&
      token.length > 0 && leaked === false && clean(once.body) &&
      uncached(once),
      'no token still reveals that offer once',
      'len=' + token.length + ' leaked=' + leaked);
    if (!token) {
      return null;
    }
    return post(SUBMIT, {
      token: token,
      text: TEXT,
      actorDn: DN
    }, done);
  }).then(function (step) {
    if (step === null) {
      log.debug('Leaving readOnly(). Stopped.');
      return;
    }
    const body = jsonOf(done);
    const back = echoed(done, token);
    const spent = String(refusedSubmit.body || '').indexOf(token) >= 0;
    t.check(done.statusCode === 200 && body && body.ok === true &&
      body.text === TEXT && body.digest === DIGEST &&
      clean(done.body) && back === false && spent === false &&
      uncached(done),
      'no token still submits that offer once',
      'status=' + done.statusCode + ' echoed=' + back);
    log.debug('Leaving readOnly().');
  });
  log.debug('Leaving readOnly(). Pending.');
  return work;
}

function run(t) {
  log.debug('Entering run().');
  if (!routesReady(t)) {
    log.debug('Leaving run(). No routes.');
    return Promise.resolve();
  }
  // An offer whose mail was not queued is refused and dropped, and this
  // process has no relay. The door is what is tested here, so the queue
  // is a stand-in that must be handed a username and never an address.
  const send = mail.send;
  const sent = [];
  mail.send = function (req) {
    sent.push(req);
    return { ok: true };
  };
  const done = address(t).then(function () {
    return revealed(t);
  }).then(function () {
    return submitted(t);
  }).then(function () {
    return scopeList(t);
  }).then(function () {
    return bearer(t);
  }).then(function () {
    return readOnly(t);
  }).then(function () {
    return holders(t);
  }).then(function () {
    t.check(sent.length > 0 && sent.every(function (req) {
      return !!req.username && req.username.indexOf('@') < 0 &&
        !Object.prototype.hasOwnProperty.call(req, 'to');
    }), 'each link is mailed to a username, never to an address',
    'sent=' + sent.length);
  }).finally(function () {
    mail.send = send;
    log.debug('Leaving run().');
  });
  log.debug('Leaving run(). Pending.');
  return done;
}

module.exports = {
  name: 'agent-evidence-routes',
  describe: 'Workload-evidence link door (#3028): address, one ' +
    'reveal, one submit, admin:write on each',
  run: run
};
