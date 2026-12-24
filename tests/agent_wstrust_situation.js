// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_situation.js
//
// ===========================================================================
// WS-TRUST KEEPS THE PROJECTION'S SITUATION (#3028, section 9).
//
// jwtDraft and projectDelegation are the real methods. evaluate is
// stubbed, and so are hostForClient and the facts read, so the
// success answer does not depend on a real host. Nothing is signed.
// Reversing a control fails the check that names it.
//
// 1. A confirmation with four non-empty strings puts them on the
//    JWT payload. The person's sub and name stay what a draft with
//    no confirmation already set. A string of spaces is kept, and
//    it is not trimmed into a different claim.
// 2. A null confirmation, and a confirmation whose four fields are
//    '', an object, or missing, does not put those properties on
//    the payload. Assigning undefined would still be a property.
// 3. A passed projection that already has an agent copies the four
//    onto the success confirmation, and the intersection stays.
//    A skip, a refusal, and a request with no agent do not. A
//    blank, an object and a missing field are omitted there too.
//    The stubs are restored.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'op-use=read';

// The delegation's person is read in the directory.
require('../ldap/ldap_server');
const wstrust = require('../ws-trust/wstrust');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_situation',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'wstrust-situation-ada';
const PERSON_DN = 'uid=' + PERSON + ',ou=users,' + BASE;
const AGENT_ID = '00000000-0000-4000-8000-00000000c028';
const AGENT_DN = 'cn=' + AGENT_ID + ',ou=agents,' + BASE;
const APP = 'wstrust-situation-app';
const CLIENT = 'wstrust-situation-3028';
const SITUATION = 'agent-for-person';
const SUBJECT = 'urn:sts:subject:wstrust-situation-ada';
const ACTOR = 'urn:sts:actor:wstrust-situation-bot';
const REL = ' rel-wstrust-situation ';
const SPACES = '   ';
const PADDED = '  ' + SUBJECT + '  ';
const SCOPE = 'pay.read';
const AUDIENCE = 'https://tools.example/wstrust-situation';
const RESOURCE = 'res-wstrust-situation';
const OPERATION = 'op-use';
const ISSUER = 'https://idp.example/wstrust-situation';

const state = {
  answer: null,
  hostCalls: []
};

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function hasClaim(obj, name) {
  log.debug('Entering hasClaim().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving hasClaim().');
  return present;
}

function fourAbsent(obj) {
  log.debug('Entering fourAbsent().');
  const absent = !hasClaim(obj, 'situation') &&
    !hasClaim(obj, 'subject') &&
    !hasClaim(obj, 'actor') &&
    !hasClaim(obj, 'relationshipId');
  log.debug('Leaving fourAbsent().');
  return absent;
}

function fourMatch(obj) {
  log.debug('Entering fourMatch().');
  const match = !!(obj && obj.situation === SITUATION &&
    obj.subject === SUBJECT && obj.actor === ACTOR &&
    obj.relationshipId === REL);
  log.debug('Leaving fourMatch().');
  return match;
}

function rootClean(answer) {
  log.debug('Entering rootClean().');
  const clean = fourAbsent(answer);
  log.debug('Leaving rootClean().');
  return clean;
}

function leaks(value, text) {
  log.debug('Entering leaks().');
  const raw = detail(value);
  const yes = raw.indexOf(text) >= 0;
  log.debug('Leaving leaks().');
  return yes;
}

function lists() {
  log.debug('Entering lists().');
  const held = {
    scopes: [SCOPE],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION]
  };
  log.debug('Leaving lists().');
  return held;
}

function withFields(extra) {
  log.debug('Entering withFields().');
  const held = lists();
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    held[key] = over[key];
  });
  log.debug('Leaving withFields().');
  return held;
}

function sameLists(held) {
  log.debug('Entering sameLists().');
  const scopes = held && held.scopes;
  const audiences = held && held.audiences;
  const resources = held && held.resources;
  const operations = held && held.operations;
  const same = !!(scopes && scopes.length === 1 &&
    scopes[0] === SCOPE &&
    audiences && audiences.length === 1 &&
    audiences[0] === AUDIENCE &&
    resources && resources.length === 1 &&
    resources[0] === RESOURCE &&
    operations && operations.length === 1 &&
    operations[0] === OPERATION);
  log.debug('Leaving sameLists().');
  return same;
}

function samePerson(plain, carried) {
  log.debug('Entering samePerson().');
  const same = !!(plain && carried && plain.sub &&
    plain.name === PERSON &&
    carried.sub === plain.sub &&
    carried.name === plain.name &&
    carried.name === PERSON);
  log.debug('Leaving samePerson().');
  return same;
}

function engineOf() {
  log.debug('Entering engineOf().');
  const deps = wstrust.WsTrust.defaultDeps();
  deps.applications = {
    get: function (name) {
      if (name === APP) {
        return {
          identifier: APP,
          fields: { oauthClientId: CLIENT }
        };
      }
      return null;
    },
    forClientId: function () {
      return null;
    }
  };
  const engine = new wstrust.WsTrust(deps);
  log.debug('Leaving engineOf().');
  return engine;
}

function draft(engine, confirmation) {
  log.debug('Entering draft().');
  let failed = '';
  let payload = null;
  try {
    const built = engine.jwtDraft(PERSON, AUDIENCE, 5, [], '', '',
      ISSUER, [], confirmation);
    payload = built && built.payload;
  } catch (e) {
    // jwtDraft has to return the claims. A throw is not a payload,
    // so the case records it and the check fails it.
    log.debug('Caught in draft(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving draft().');
  return { failed: failed, payload: payload };
}

function authFor(subject) {
  log.debug('Entering authFor().');
  const auth = {
    subject: subject,
    delegation: {
      element: 'ActAs',
      requester: APP,
      tokenId: 'rst-situation'
    }
  };
  log.debug('Leaving authFor().');
  return auth;
}

function project(engine, subject) {
  log.debug('Entering project().');
  state.hostCalls.length = 0;
  let failed = '';
  let projected = null;
  try {
    projected = engine.projectDelegation(authFor(subject), '', '');
  } catch (e) {
    // The method catches a lookup throw. One that escapes is not a
    // confirmation, and the case still records it.
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { failed: failed, projected: projected };
}

function passedAnswer(extra) {
  log.debug('Entering passedAnswer().');
  const answer = {
    ok: true,
    applies: true,
    scopes: [SCOPE],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION]
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    answer[key] = over[key];
  });
  log.debug('Leaving passedAnswer().');
  return answer;
}

function carried(t, engine) {
  log.debug('Entering carried().');
  t.log.info('=== 1. four non-empty strings ===');
  const plain = draft(engine, null);
  const full = draft(engine, withFields({
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  }));
  const plainPayload = plain.payload;
  const fullPayload = full.payload;
  t.check(!plain.failed && !full.failed &&
    fourAbsent(plainPayload) && fourMatch(fullPayload) &&
    samePerson(plainPayload, fullPayload) &&
    fullPayload.subject !== fullPayload.sub &&
    fullPayload.scope === SCOPE,
    '1. the four claims are on the payload, and the person ' +
      'subject is unchanged',
    detail({
      failed: plain.failed || full.failed,
      sub: fullPayload && fullPayload.sub,
      name: fullPayload && fullPayload.name,
      subject: fullPayload && fullPayload.subject
    }));
  const spaced = draft(engine, withFields({
    situation: SPACES,
    subject: PADDED
  }));
  const spacedPayload = spaced.payload;
  t.check(!spaced.failed && spacedPayload &&
    spacedPayload.situation === SPACES &&
    spacedPayload.subject === PADDED &&
    !hasClaim(spacedPayload, 'actor') &&
    !hasClaim(spacedPayload, 'relationshipId') &&
    samePerson(plainPayload, spacedPayload) &&
    spacedPayload.subject !== spacedPayload.sub,
    '1. a string of spaces is copied as itself and is not trimmed',
    detail({
      failed: spaced.failed,
      situation: spacedPayload && spacedPayload.situation,
      subject: spacedPayload && spacedPayload.subject
    }));
  log.debug('Leaving carried().');
}

// The delegations above the token's own, from the register.
function above(t, engine) {
  log.debug('Entering above().');
  const one = 'urn:uuid:00000000-0000-4000-8000-00000000c128';
  const two = 'urn:uuid:00000000-0000-4000-8000-00000000c228';
  const chainOf = function (from, to, more) {
    const made = delegations.grant(Object.assign({ delegator: from,
      delegate: to, sponsor: PERSON_DN, operations: ['read'],
      scopes: ['read'], expiresAt: '2099-01-01T00:00:00Z' }, more));
    t.check(made.ok === true, 'fixture: a delegation', JSON.stringify(made));
    return made.ok ? made.relationship.id : '';
  };
  const top = chainOf(PERSON_DN, one, { depth: 2, delegates: [two] });
  const below = chainOf(one, two, { parent: top });
  const said = [below, top].map(function (id) {
    return (draft(engine, withFields({ relationshipId: id })).payload || {})
      .relationshipAncestors;
  });
  t.check(JSON.stringify(said[0]) === JSON.stringify([top]) &&
    said[1] === undefined, '1. and the delegations above that one',
  JSON.stringify(said));
  [below, top].forEach(function (id) {
    delegations.revoke(id);
  });
  log.debug('Leaving above().');
}

function omitted(t, engine) {
  log.debug('Entering omitted().');
  t.log.info('=== 2. empty, object, missing, null ===');
  const plain = draft(engine, null);
  const empty = draft(engine, withFields({
    situation: '',
    subject: '',
    actor: '',
    relationshipId: ''
  }));
  const object = draft(engine, withFields({
    situation: { kind: SITUATION },
    subject: { sub: SUBJECT },
    actor: { sub: ACTOR },
    relationshipId: { id: REL }
  }));
  const missing = draft(engine, lists());
  const emptyPayload = empty.payload;
  const objectPayload = object.payload;
  const missingPayload = missing.payload;
  const objectText = detail(objectPayload);
  t.check(!plain.failed && !empty.failed && !object.failed &&
    !missing.failed &&
    fourAbsent(plain.payload) && fourAbsent(emptyPayload) &&
    fourAbsent(objectPayload) && fourAbsent(missingPayload) &&
    objectText.indexOf('[object Object]') < 0 &&
    objectText.indexOf(SITUATION) < 0 &&
    samePerson(plain.payload, emptyPayload) &&
    samePerson(plain.payload, objectPayload) &&
    samePerson(plain.payload, missingPayload),
    '2. null, a blank, an object and a missing field set no ' +
      'situation property',
    detail({
      failed: plain.failed || empty.failed || object.failed ||
        missing.failed,
      empty: emptyPayload && emptyPayload.situation,
      object: objectPayload && objectPayload.actor,
      missing: missingPayload && missingPayload.relationshipId
    }));
  log.debug('Leaving omitted().');
}

function successOf(t, engine) {
  log.debug('Entering successOf().');
  t.log.info('=== 3. the success confirmation ===');
  state.answer = passedAnswer({
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  });
  const passed = project(engine, AGENT_DN);
  const passedAnswered = passed.projected;
  const confirmation = passedAnswered && passedAnswered.confirmation;
  t.check(!passed.failed && passedAnswered &&
    passedAnswered.ok === true &&
    passedAnswered.applies === true &&
    passedAnswered.errorCode === '' &&
    fourMatch(confirmation) && sameLists(confirmation) &&
    rootClean(passedAnswered) &&
    state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT,
    '3. a passed projection copies the four onto the ' +
      'confirmation and keeps the intersection',
    detail({
      failed: passed.failed,
      hosts: state.hostCalls.slice(),
      confirmation: confirmation
    }));
  state.answer = {
    ok: true,
    applies: false,
    scopes: [SCOPE],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  const skipped = project(engine, AGENT_DN);
  const skipAnswer = skipped.projected;
  t.check(!skipped.failed && skipAnswer &&
    skipAnswer.ok === true && skipAnswer.applies === false &&
    !skipAnswer.confirmation && fourAbsent(skipAnswer) &&
    !leaks(skipAnswer, SITUATION) &&
    !leaks(skipAnswer, SUBJECT) &&
    !leaks(skipAnswer, ACTOR) &&
    !leaks(skipAnswer, REL) &&
    state.hostCalls.length === 1 &&
    state.hostCalls[0] === CLIENT,
    '3. a skip does not carry the four',
    detail({ failed: skipped.failed, answer: skipAnswer }));
  state.answer = {
    ok: false,
    applies: true,
    errors: ['refused'],
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  const refused = project(engine, AGENT_DN);
  const refusedAnswer = refused.projected;
  t.check(!refused.failed && refusedAnswer &&
    refusedAnswer.ok === false &&
    refusedAnswer.applies === true &&
    !refusedAnswer.confirmation && fourAbsent(refusedAnswer) &&
    !leaks(refusedAnswer, SITUATION) &&
    !leaks(refusedAnswer, SUBJECT) &&
    !leaks(refusedAnswer, ACTOR) &&
    !leaks(refusedAnswer, REL),
    '3. a refusal does not carry the four',
    detail({ failed: refused.failed, answer: refusedAnswer }));
  state.answer = passedAnswer({
    situation: '',
    subject: { sub: SUBJECT },
    relationshipId: ''
  });
  const blanks = project(engine, AGENT_DN);
  const blankAnswer = blanks.projected;
  const blankConfirmation = blankAnswer && blankAnswer.confirmation;
  t.check(!blanks.failed && blankAnswer &&
    blankAnswer.ok === true && blankAnswer.applies === true &&
    sameLists(blankConfirmation) &&
    fourAbsent(blankConfirmation) &&
    !leaks(blankConfirmation, SUBJECT) &&
    !leaks(blankConfirmation, '[object Object]'),
    '3. a blank, an object and a missing field are omitted from ' +
      'the confirmation',
    detail({
      failed: blanks.failed,
      confirmation: blankConfirmation
    }));
  state.answer = passedAnswer({
    situation: SPACES,
    subject: PADDED,
    actor: '',
    relationshipId: { id: REL }
  });
  const spaced = project(engine, AGENT_DN);
  const spacedAnswer = spaced.projected;
  const spacedConfirmation = spacedAnswer &&
    spacedAnswer.confirmation;
  t.check(!spaced.failed && spacedConfirmation &&
    spacedConfirmation.situation === SPACES &&
    spacedConfirmation.subject === PADDED &&
    !hasClaim(spacedConfirmation, 'actor') &&
    !hasClaim(spacedConfirmation, 'relationshipId') &&
    sameLists(spacedConfirmation),
    '3. the confirmation keeps a string of spaces and drops an ' +
      'object',
    detail({
      failed: spaced.failed,
      situation: spacedConfirmation && spacedConfirmation.situation,
      subject: spacedConfirmation && spacedConfirmation.subject
    }));
  state.answer = {
    ok: true,
    applies: false,
    situation: SITUATION,
    subject: SUBJECT,
    actor: ACTOR,
    relationshipId: REL
  };
  const person = project(engine, PERSON_DN);
  const personAnswer = person.projected;
  t.check(!person.failed && personAnswer &&
    personAnswer.ok === true && personAnswer.applies === false &&
    !personAnswer.confirmation && fourAbsent(personAnswer) &&
    !leaks(personAnswer, SITUATION) &&
    !leaks(personAnswer, SUBJECT) &&
    state.hostCalls.length === 0,
    '3. a request with no agent does not gain a situation',
    detail({
      failed: person.failed,
      hosts: state.hostCalls.slice(),
      answer: personAnswer
    }));
  log.debug('Leaving successOf().');
}

function install() {
  log.debug('Entering install().');
  exchange.evaluate = function () {
    return state.answer;
  };
  hosts.hostForClient = function (clientId) {
    state.hostCalls.push(clientId);
    return '';
  };
  facts.evaluate = function () {
    return { ok: true };
  };
  log.debug('Leaving install().');
}

function run(t) {
  log.debug('Entering run().');
  const previousEvaluate = exchange.evaluate;
  const previousHost = hosts.hostForClient;
  const previousFacts = facts.evaluate;
  const engine = engineOf();
  try {
    install();
    t.check(typeof engine.jwtDraft === 'function' &&
      typeof engine.projectDelegation === 'function' &&
      typeof previousEvaluate === 'function' &&
      typeof previousHost === 'function' &&
      typeof previousFacts === 'function',
      'fixture: jwtDraft and projectDelegation are on the instance',
      typeof engine.jwtDraft);
    carried(t, engine);
    above(t, engine);
    omitted(t, engine);
    successOf(t, engine);
  } finally {
    exchange.evaluate = previousEvaluate;
    hosts.hostForClient = previousHost;
    facts.evaluate = previousFacts;
  }
  t.check(exchange.evaluate === previousEvaluate &&
    hosts.hostForClient === previousHost &&
    facts.evaluate === previousFacts,
    '3. evaluate, hostForClient and the facts read are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_situation',
  describe: 'WS-Trust copies an agent projection\'s situation onto ' +
    'the JWT only when each field is a non-empty string (#3028)',
  run: require('./tools/operation_classes').during('op-use=read',
    require('./tools/delegators_hold_all').during(
      require('./tools/agents_all_registered').during(run)))
};
