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
const HttpStatus = require('../common/http_status');
const api = require('../mgmt-api/agent_evidence_api');
const mail = require('../common/mail');
const { gated } = require('./tools/agent_callers');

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

const ACTOR_CODE = 'STS-AGENT-0270';
const TEXT = 'SUBMIT-TEXT-THE-PERSON-WROTE';
const STORED = 'OFFER-TEXT-MUST-NOT-BE-STORED';
const MAILBOX = 'ada-evidence@example.test';
const DIGEST = nodeCrypto.createHash('sha256')
  .update('workload-evidence-door', 'utf8').digest('hex');

// Made by `people()`, before a case runs.
const made = {
  owner: '', operator: '', sponsor: '', stranger: '', dn: '', agent: ''
};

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

function asCaller(name, scopes, more) {
  log.debug('Entering asCaller().');
  const res = response();
  res.locals.apiCaller = gated(Object.assign({ name: name, kind: 'person',
    realm: 'default', scopes: scopes }, more || {}));
  log.debug('Leaving asCaller().');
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
    agentId: made.agent,
    digest: DIGEST,
    addresseeDn: made.owner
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
    address: MAILBOX,
    email: MAILBOX
  }), res).then(function () {
    const body = jsonOf(res);
    const text = String(res.body || '');
    const refused = res.statusCode === HttpStatus.BAD_REQUEST && body &&
      body.ok === false && sentence(body) === ADDRESS &&
      codeOf(res) === ADDRESS_CODE;
    const ignored = res.statusCode === HttpStatus.OK && body &&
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
  const work = post(OFFER, fields(), offered).then(function () {
    const body = jsonOf(offered);
    const id = body && body.offerId;
    t.check(offered.statusCode === HttpStatus.OK && body && body.ok === true &&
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
    t.check(once.statusCode === HttpStatus.OK && body && body.ok === true &&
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
    t.check(again.statusCode === HttpStatus.BAD_REQUEST &&
      body && body.ok === false &&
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
  const missing = asCaller(made.owner, ['admin:write']);
  const done = asCaller(made.owner, ['admin:write']);
  const again = asCaller(made.owner, ['admin:write']);
  let token = '';
  const work = post(OFFER, fields(), offered).then(function () {
    const body = jsonOf(offered);
    const id = body && body.offerId;
    t.check(offered.statusCode === HttpStatus.OK && body && body.ok === true &&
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
    t.check(once.statusCode === HttpStatus.OK && token.length > 0,
      'the submit uses the revealed token',
      'len=' + token.length);
    if (!token) {
      return null;
    }
    return post(SUBMIT, {
      token: token,
      digest: DIGEST,
      attestation: STORED
    }, missing);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(missing);
    const back = echoed(missing, token);
    t.check(missing.statusCode === HttpStatus.BAD_REQUEST && body &&
      body.ok === false && sentence(body) === NAME_TEXT &&
      codeOf(missing) === TEXT_CODE && clean(missing.body) &&
      back === false && uncached(missing),
      'a submit with no text is refused and copies nothing stored',
      'status=' + missing.statusCode + ' echoed=' + back);
    return post(SUBMIT, {
      token: token,
      text: TEXT
    }, done);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(done);
    const back = echoed(done, token);
    t.check(done.statusCode === HttpStatus.OK && body && body.ok === true &&
      body.text === TEXT && body.digest === DIGEST &&
      body.text !== DIGEST && clean(done.body) &&
      back === false && uncached(done),
      'the recorded text is the text the person submitted',
      'status=' + done.statusCode + ' echoed=' + back);
    return post(SUBMIT, {
      token: token,
      text: TEXT
    }, again);
  }).then(function (step) {
    if (step === null) {
      log.debug('Leaving submitted(). Stopped.');
      return;
    }
    const body = jsonOf(again);
    const back = echoed(again, token);
    t.check(again.statusCode === HttpStatus.BAD_REQUEST && body &&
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
  const stranger = asCaller(made.stranger, ['admin:read']);
  const writer = asCaller(made.stranger, ['admin:write']);
  const work = post(OFFER, fields({
    addresseeRole: 'operator'
  }), stranger).then(function () {
    const body = jsonOf(stranger);
    t.check(stranger.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(stranger) === WRITE_CODE && clean(stranger.body) &&
      uncached(stranger),
      'a scope list without admin:write is 403 for a stranger',
      'status=' + stranger.statusCode);
    return post(OFFER, fields(), writer);
  }).then(function () {
    const body = jsonOf(writer);
    t.check(writer.statusCode !== HttpStatus.FORBIDDEN &&
      writer.statusCode === HttpStatus.OK &&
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
  const work = post(OFFER, fields(), read, {
    authorization: 'Bearer ' + weak
  }).then(function () {
    const body = jsonOf(read);
    t.check(read.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(read) === WRITE_CODE && clean(read.body) &&
      uncached(read),
      'a bearer token without admin:write is 403',
      'status=' + read.statusCode);
    return post(OFFER, fields(), garbage, {
      authorization: 'Bearer not-a-token'
    });
  }).then(function () {
    const body = jsonOf(garbage);
    t.check(garbage.statusCode === HttpStatus.FORBIDDEN && body &&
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

// The owner, the sponsor and the operator of one agent, and somebody
// who is none of them.
function people(t) {
  log.debug('Entering people().');
  const ldap = require('../ldap/ldap_server');
  const agents = require('../common/agents');
  const stamp = nodeCrypto.randomBytes(3).toString('hex');
  ['owner', 'sponsor', 'operator', 'stranger'].forEach(function (what) {
    made[what] = 'ev-' + what + '-' + stamp;
    const created = userOf(ldap, made[what], what);
    t.check(!!created && created.ok !== false,
      'the ' + what + ' exists', JSON.stringify(created &&
        created.errors));
  });
  const created = agents.act('create', {
    owner: made.owner,
    sponsor: made.sponsor,
    operators: [made.operator],
    purpose: 'evidence door ' + stamp
  }, 'the-admin');
  made.agent = String((created && created.agent && created.agent.id) ||
    '');
  made.dn = String(agents.person(made.owner).dn || '');
  t.check(!!made.agent && !!made.dn, 'the agent is registered',
    JSON.stringify(created && created.errors));
  log.debug('Leaving people().');
  return !!made.agent && !!made.dn;
}

async function holders(t) {
  log.debug('Entering holders().');
  for (const what of ['owner', 'operator']) {
    const res = asCaller(made[what], ['owner:write']);
    await post(OFFER, fields(), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.OK && body && body.ok === true &&
      clean(res.body) && uncached(res),
      'the ' + what + ' offers without admin:write',
      'status=' + res.statusCode);
  }
  const barred = [
    ['the sponsor', asCaller(made.sponsor, ['owner:write'])],
    ['the owner\'s name in another realm', asCaller(made.owner,
      ['owner:write'], { realm: 'elsewhere' })],
    ['an application with the owner\'s name', asCaller(made.owner,
      ['owner:write'], { kind: 'application' })]
  ];
  for (const [who, res] of barred) {
    await post(OFFER, fields(), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.FORBIDDEN &&
      body && body.ok === false &&
      sentence(body) === NEEDS_WRITE && codeOf(res) === WRITE_CODE &&
      clean(res.body) && uncached(res),
      who + ' is not an owner or an operator',
      'status=' + res.statusCode);
  }
  log.debug('Leaving holders().');
}

// What the body used to be believed about.
async function derived(t) {
  log.debug('Entering derived().');
  const admin = function () {
    return asCaller(made.stranger, ['admin:write']);
  };
  const cases = [
    ['a stranger the body calls an owner is not mailed a link',
      { addresseeDn: made.stranger, addresseeRole: 'owner' },
      'STS-AGENT-0263'],
    ['the sponsor the body calls an operator is not either',
      { addresseeDn: made.sponsor, addresseeRole: 'operator' },
      'STS-AGENT-0263'],
    ['an addressee the directory does not hold is refused',
      { addresseeDn: 'ev-nobody' }, 'STS-AGENT-0312'],
    ['an agent the register does not hold is refused',
      { agentId: 'no-such-agent' }, 'STS-AGENT-0314']
  ];
  for (const [what, over, code] of cases) {
    const res = admin();
    await post(OFFER, fields(over), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.BAD_REQUEST &&
      body && body.ok === false &&
      codeOf(res) === code && clean(res.body) && uncached(res),
      what, 'status=' + res.statusCode + ' code=' + codeOf(res));
  }
  const offered = admin();
  await post(OFFER, fields({ realm: 'elsewhere',
    addresseeRole: 'administrator' }), offered);
  const revealed = admin();
  await post(REVEAL, { offerId: (jsonOf(offered) || {}).offerId },
    revealed);
  const token = (jsonOf(revealed) || {}).token;
  t.check(!!token, 'a link to forge an answer to is offered',
    'status=' + revealed.statusCode);
  const forged = [
    ['an administrator who names the addressee is not the addressee',
      admin()],
    ['a request with no token is nobody', response()]
  ];
  for (const [what, res] of forged) {
    await post(SUBMIT, { token: token, text: TEXT, actorDn: made.dn },
      res);
    t.check(res.statusCode === HttpStatus.BAD_REQUEST &&
      codeOf(res) === ACTOR_CODE &&
      clean(res.body), what,
      'status=' + res.statusCode + ' code=' + codeOf(res));
  }
  const owner = asCaller(made.owner, ['owner:write']);
  await post(SUBMIT, { token: token, text: TEXT }, owner);
  const body = jsonOf(owner);
  t.check(owner.statusCode === HttpStatus.OK && body && body.ok === true &&
    body.addresseeRole === 'owner' && body.addresseeDn === made.dn &&
    body.realm === 'default',
    'the owner submits, and the role and the realm are the server\'s',
    owner.body);
  log.debug('Leaving derived().');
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
  const done = asCaller(made.owner, ['admin:write']);
  let id = '';
  let token = '';
  const headers = { authorization: 'Bearer ' + weak };
  const work = post(OFFER, fields(), offered).then(function () {
    const body = jsonOf(offered);
    id = body && body.offerId ? String(body.offerId) : '';
    t.check(offered.statusCode === HttpStatus.OK && body && body.ok === true &&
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
    t.check(refusedReveal.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(refusedReveal) === WRITE_CODE &&
      !Object.prototype.hasOwnProperty.call(body, 'token') &&
      clean(text) && uncached(refusedReveal),
      'a read token that names the offer does not reveal it',
      'status=' + refusedReveal.statusCode);
    return post(SUBMIT, {
      offerId: id,
      token: 'not-the-link',
      text: TEXT
    }, refusedSubmit, headers);
  }).then(function (step) {
    if (step === null) {
      return null;
    }
    const body = jsonOf(refusedSubmit);
    t.check(refusedSubmit.statusCode === HttpStatus.FORBIDDEN && body &&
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
    t.check(once.statusCode === HttpStatus.OK && body && body.ok === true &&
      token.length > 0 && leaked === false && clean(once.body) &&
      uncached(once),
      'no token still reveals that offer once',
      'len=' + token.length + ' leaked=' + leaked);
    if (!token) {
      return null;
    }
    return post(SUBMIT, {
      token: token,
      text: TEXT
    }, done);
  }).then(function (step) {
    if (step === null) {
      log.debug('Leaving readOnly(). Stopped.');
      return;
    }
    const body = jsonOf(done);
    const back = echoed(done, token);
    const spent = String(refusedSubmit.body || '').indexOf(token) >= 0;
    t.check(done.statusCode === HttpStatus.OK && body && body.ok === true &&
      body.text === TEXT && body.digest === DIGEST &&
      clean(done.body) && back === false && spent === false &&
      uncached(done),
      'and the addressee still submits it once',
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
  if (!people(t)) {
    log.debug('Leaving run(). Nobody.');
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
    return derived(t);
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
