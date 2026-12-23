// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oid4vc_agent_presentation.js
//
// ===========================================================================
// OID4VP PRESENTATION OF AN AGENT OR DELEGATION CREDENTIAL (#3028).
// The verifier re-reads the stored relationship only after the issuer
// signature has verified, and only when the type is exactly one of
// those two names. Any other credential keeps the checks it had.
// A credential confers no authority.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const helpers = require('../common/helpers');
const stsCrypto = require('../common/crypto');
const delegations = require('../common/agent_delegations');
const issuance = require('../common/agent_issuance');
const issuer = require('../oid4vc/vc_issuer');
const verifier = require('../oid4vc/vc_verifier');

const log = require('bunyan').createLogger({
  name: 'oid4vc_agent_presentation',
  level: process.env.LOG_LEVEL || 'info'
});

const IDENTITY = 'urn:iya:sts:sd-jwt-vc:identity';
const CLIENT = 'urn:sts:client:payroll-app';
const NONCE = 'presentation-nonce-1';
const DELEGATOR = 'uid=ada,ou=people,dc=example,dc=test';
const DELEGATE = 'uid=agent-one,ou=agents,dc=example,dc=test';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const DIRECTION = 'There is no delegation in that direction.';
const STORED = 'Stored relationship';
const LINK = 'the-stored-delegation';
const SIGNATURE = 'Issuer signature';

function disclosure(name, value) {
  log.debug('Entering disclosure().');
  const salt = helpers.b64u(nodeCrypto.randomBytes(16));
  const encoded = helpers.b64u(Buffer.from(JSON.stringify(
    [salt, name, value]), 'utf8'));
  const digest = helpers.b64u(stsCrypto.digest('sha256',
    Buffer.from(encoded, 'ascii')));
  log.debug('Leaving disclosure().');
  return { encoded: encoded, digest: digest };
}

function holderKey() {
  log.debug('Entering holderKey().');
  const pair = nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256'
  });
  const full = pair.publicKey.export({ format: 'jwk' });
  const jwk = { kty: full.kty, crv: full.crv, x: full.x, y: full.y };
  log.debug('Leaving holderKey().');
  return { privateKey: pair.privateKey, jwk: jwk };
}

function jws(header, payload, key) {
  log.debug('Entering jws().');
  const input = Buffer.from(JSON.stringify(header))
    .toString('base64url') + '.' +
    Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = nodeCrypto.sign('sha256', Buffer.from(input), {
    key: key, dsaEncoding: 'ieee-p1363'
  });
  const out = input + '.' + signature.toString('base64url');
  log.debug('Leaving jws().');
  return out;
}

function present(visible, hidden, holder) {
  log.debug('Entering present().');
  const payload = Object.assign({}, visible || {});
  if (!payload.iss) {
    payload.iss = 'https://issuer.example/oid4vci';
  }
  if (!payload.sub) {
    payload.sub = 'urn:uuid:holder';
  }
  const now = Math.floor(Date.now() / 1000);
  payload.nbf = now - 60;
  payload.exp = now + 3600;
  const list = hidden || [];
  const encoded = [];
  const digests = [];
  for (let i = 0; i < list.length; i++) {
    const one = disclosure(list[i].name, list[i].value);
    encoded.push(one.encoded);
    digests.push(one.digest);
  }
  payload._sd = digests;
  payload._sd_alg = 'sha-256';
  payload.cnf = { jwk: holder.jwk };
  const issuerJwt = helpers.signJwt(payload, {}, {
    algorithm: 'RS256',
    header: { typ: 'dc+sd-jwt' }
  });
  const withoutKb = [issuerJwt].concat(encoded).join('~') + '~';
  const sdHash = helpers.b64u(stsCrypto.digest('sha256',
    Buffer.from(withoutKb, 'ascii')));
  const kb = jws({ alg: 'ES256', typ: 'kb+jwt' }, {
    iat: Math.floor(Date.now() / 1000),
    nonce: NONCE,
    aud: CLIENT,
    sd_hash: sdHash
  }, holder.privateKey);
  const out = withoutKb + kb;
  log.debug('Leaving present().');
  return out;
}

function parties() {
  log.debug('Entering parties().');
  const out = [
    { name: 'delegator', value: DELEGATOR },
    { name: 'delegate', value: DELEGATE }
  ];
  log.debug('Leaving parties().');
  return out;
}

async function verify(presentation, vct) {
  log.debug('Entering verify().');
  const result = await verifier.verifyPresentation(presentation, {
    clientId: CLIENT,
    nonce: NONCE,
    requested: [],
    expectedVct: vct
  });
  log.debug('Leaving verify().');
  return result;
}

function checkNamed(result, name) {
  log.debug('Entering checkNamed().');
  const checks = result && result.checks ? result.checks : [];
  let found = null;
  for (let i = 0; i < checks.length; i++) {
    if (checks[i] && checks[i].name === name) {
      found = checks[i];
      break;
    }
  }
  log.debug('Leaving checkNamed().');
  return found;
}

function countNamed(result, name) {
  log.debug('Entering countNamed().');
  const checks = result && result.checks ? result.checks : [];
  let n = 0;
  for (let i = 0; i < checks.length; i++) {
    if (checks[i] && checks[i].name === name) {
      n = n + 1;
    }
  }
  log.debug('Leaving countNamed().');
  return n;
}

function othersOk(result) {
  log.debug('Entering othersOk().');
  const checks = result && result.checks ? result.checks : [];
  let ok = true;
  for (let i = 0; i < checks.length; i++) {
    if (checks[i].name !== STORED && !checks[i].ok) {
      ok = false;
      break;
    }
  }
  log.debug('Leaving othersOk().');
  return ok;
}

function failedText(result) {
  log.debug('Entering failedText().');
  const checks = result && result.checks ? result.checks : [];
  const names = [];
  for (let i = 0; i < checks.length; i++) {
    if (!checks[i].ok) {
      names.push(checks[i].name + ': ' + checks[i].detail);
    }
  }
  log.debug('Leaving failedText().');
  return names.join(' | ');
}

function badSignature(presentation) {
  log.debug('Entering badSignature().');
  const parts = String(presentation).split('~');
  const segs = parts[0].split('.');
  const sig = segs[2] || '';
  const last = sig.slice(-1) === 'A' ? 'B' : 'A';
  segs[2] = sig.slice(0, -1) + last;
  parts[0] = segs.join('.');
  const out = parts.join('~');
  log.debug('Leaving badSignature().');
  return out;
}

function tooFew(presentation) {
  log.debug('Entering tooFew().');
  const jwt = String(presentation).split('~')[0];
  log.debug('Leaving tooFew().');
  return jwt;
}

function noCode(result) {
  log.debug('Entering noCode().');
  const text = JSON.stringify(result);
  const clean = text.indexOf('STS-') < 0 && result &&
    result.authority !== true;
  log.debug('Leaving noCode().');
  return clean;
}

async function run(t) {
  log.debug('Entering run().');
  const originalLive = delegations.live;
  const originalPresent = issuer.presentCredential;
  const originalUse = issuance.mayUse;
  const calls = [];
  const answer = { ok: true, sentence: DIRECTION, throwing: false };
  function stubLive(delegator, delegate) {
    log.debug('Entering stubLive().');
    calls.push([delegator, delegate]);
    if (answer.throwing) {
      log.debug('Leaving stubLive().');
      throw new Error('the store could not be read');
    }
    const out = answer.ok ? { ok: true, relationship: { id: LINK } } :
      { ok: false, errors: [answer.sentence] };
    log.debug('Leaving stubLive().');
    return out;
  }
  delegations.live = stubLive;
  const uses = [];
  issuance.mayUse = function (token) {
    uses.push(token);
    return answer.held ? { ok: false, refused: { code: 'STS-AGENT-0223' } }
      : { ok: true };
  };
  const holder = holderKey();
  try {
    const human = present({ vct: IDENTITY }, [], holder);
    const humanResult = await verify(human, IDENTITY);
    t.check(calls.length === 0 && countNamed(humanResult, STORED) === 0 &&
      checkNamed(humanResult, SIGNATURE) &&
      checkNamed(humanResult, SIGNATURE).ok === true &&
      humanResult.ok === true,
      'an identity credential does not re-read a delegation',
      failedText(humanResult));
    const notAgent = await verify(present({ vct: 'NotAgentCredential' },
      parties(), holder), 'NotAgentCredential');
    t.check(calls.length === 0 && countNamed(notAgent, STORED) === 0 &&
      notAgent.ok === true,
      'NotAgentCredential is not an agent credential',
      failedText(notAgent));
    const contains = await verify(present({
      vct: 'AgentCredentialExtra'
    }, parties(), holder), 'AgentCredentialExtra');
    t.check(calls.length === 0 && countNamed(contains, STORED) === 0 &&
      contains.ok === true,
      'a name that only contains AgentCredential is not one',
      failedText(contains));
    const ish = await verify(present({
      vct: IDENTITY, type: 'DelegationCredentialish'
    }, parties(), holder), IDENTITY);
    t.check(calls.length === 0 && countNamed(ish, STORED) === 0 &&
      ish.ok === true,
      'a longer delegation name is not a delegation credential',
      failedText(ish));

    answer.ok = true;
    answer.throwing = false;
    const agent = await verify(present({ vct: 'AgentCredential' },
      parties(), holder), 'AgentCredential');
    const agentHop = calls[calls.length - 1];
    const agentRel = checkNamed(agent, STORED);
    t.check(calls.length === 1 && agentHop && agentHop.length === 2 &&
      agentHop[0] === DELEGATOR && agentHop[1] === DELEGATE &&
      agentHop[0] !== CLIENT && agentHop[1] !== CLIENT &&
      agent.disclosed.indexOf('delegator') >= 0 &&
      agent.disclosed.indexOf('delegate') >= 0 &&
      agentRel && agentRel.ok === true &&
      countNamed(agent, STORED) === 1 && othersOk(agent) &&
      agent.ok === true && agent.authority !== true &&
      String(agentRel.detail).indexOf('STS-') < 0 &&
      String(agentRel.detail).indexOf('token') < 0,
      'a live AgentCredential re-reads the disclosed parties',
      JSON.stringify(agentHop) + ' ' + failedText(agent));
    const delegation = await verify(present({
      vct: 'DelegationCredential'
    }, parties(), holder), 'DelegationCredential');
    const delegationHop = calls[calls.length - 1];
    const delegationRel = checkNamed(delegation, STORED);
    t.check(calls.length === 2 && delegationHop &&
      delegationHop[0] === DELEGATOR &&
      delegationHop[1] === DELEGATE &&
      delegationRel && delegationRel.ok === true &&
      delegation.ok === true && delegation.authority !== true,
      'a live DelegationCredential re-reads the same way',
      JSON.stringify(delegationHop) + ' ' + failedText(delegation));
    const byTypes = await verify(present({
      vct: IDENTITY,
      types: ['VerifiableCredential', 'AgentCredential'],
      delegator: DELEGATOR,
      delegate: DELEGATE
    }, [], holder), IDENTITY);
    const typesHop = calls[calls.length - 1];
    t.check(calls.length === 3 && typesHop &&
      typesHop[0] === DELEGATOR && typesHop[1] === DELEGATE &&
      checkNamed(byTypes, STORED) &&
      checkNamed(byTypes, STORED).ok === true && byTypes.ok === true,
      'the types list selects AgentCredential when vct does not',
      JSON.stringify(typesHop) + ' ' + failedText(byTypes));
    const byType = await verify(present({
      vct: IDENTITY, type: 'DelegationCredential',
      delegator: DELEGATOR, delegate: DELEGATE
    }, [], holder), IDENTITY);
    const typeHop = calls[calls.length - 1];
    t.check(calls.length === 4 && typeHop &&
      typeHop[0] === DELEGATOR && typeHop[1] === DELEGATE &&
      checkNamed(byType, STORED) &&
      checkNamed(byType, STORED).ok === true,
      'the type claim selects DelegationCredential when vct does not',
      JSON.stringify(typeHop) + ' ' + failedText(byType));
    const beforeBare = calls.length;
    const bare = await verify(present({ vct: 'AgentCredential' }, [],
      holder), 'AgentCredential');
    const bareHop = calls[calls.length - 1];
    t.check(calls.length === beforeBare + 1 && bareHop &&
      bareHop.length === 2 && bareHop[0] === undefined &&
      bareHop[1] === undefined && bareHop[0] !== CLIENT &&
      checkNamed(bare, STORED) && checkNamed(bare, STORED).ok === true,
      'absent parties are passed absent, not invented',
      JSON.stringify(bareHop));

    answer.held = true;
    const held = await verify(present({ vct: 'AgentCredential' },
      parties(), holder), 'AgentCredential');
    answer.held = false;
    const last = uses[uses.length - 1];
    t.check(held.ok === false && checkNamed(held, STORED) &&
      checkNamed(held, STORED).ok === false && othersOk(held) &&
      last.relationshipId === LINK && noCode(held),
      'a live delegation whose agent may not use it now is refused',
      failedText(held) + ' ' + JSON.stringify(last));

    answer.ok = false;
    answer.sentence = DIRECTION;
    answer.throwing = false;
    const beforeRefused = calls.length;
    const refused = await verify(present({ vct: 'AgentCredential' },
      parties(), holder), 'AgentCredential');
    const refusedRel = checkNamed(refused, STORED);
    t.check(calls.length === beforeRefused + 1 && othersOk(refused) &&
      refused.ok === false && refusedRel && refusedRel.ok === false &&
      refusedRel.detail === DIRECTION && noCode(refused),
      'a refused relationship is not a verified presentation',
      failedText(refused) + ' ' + JSON.stringify(refusedRel));
    answer.throwing = true;
    const thrown = await verify(present({ vct: 'DelegationCredential' },
      parties(), holder), 'DelegationCredential');
    const thrownRel = checkNamed(thrown, STORED);
    t.check(thrown.ok === false && thrownRel && thrownRel.ok === false &&
      thrownRel.detail === EMPTY &&
      String(thrownRel.detail).indexOf('store could not') < 0 &&
      noCode(thrown),
      'a live() throw is the empty-intersection sentence',
      JSON.stringify(thrownRel) + ' ' + failedText(thrown));
    answer.throwing = false;
    answer.ok = true;
    function throwingPresent() {
      log.debug('Entering throwingPresent().');
      log.debug('Leaving throwingPresent().');
      throw new Error('the store could not be read');
    }
    issuer.presentCredential = throwingPresent;
    let blew = false;
    let blown = null;
    try {
      blown = await verify(present({ vct: 'AgentCredential' },
        parties(), holder), 'AgentCredential');
    } catch (e) {
      // The verifier must turn the throw into a failed check. A throw
      // that escapes is the control failing.
      log.debug('Caught in run(): ' + ((e && e.message) || e));
      blew = true;
    } finally {
      issuer.presentCredential = originalPresent;
    }
    const blownRel = checkNamed(blown, STORED);
    t.check(blew === false && blown && blown.ok === false &&
      blownRel && blownRel.ok === false && blownRel.detail === EMPTY &&
      String(blownRel.detail).indexOf('store could not') < 0 &&
      noCode(blown),
      'a throw from presentCredential does not accept the presentation',
      blew ? 'threw' : JSON.stringify(blownRel));

    const beforeForged = calls.length;
    const forged = await verify(badSignature(present({
      vct: 'AgentCredential'
    }, parties(), holder)), 'AgentCredential');
    const forgedSig = checkNamed(forged, SIGNATURE);
    t.check(calls.length === beforeForged &&
      countNamed(forged, STORED) === 0 && forgedSig &&
      forgedSig.ok === false && forged.ok === false &&
      forged.vct === 'AgentCredential',
      'a bad issuer signature does not re-read the relationship',
      'calls ' + (calls.length - beforeForged) + ' ' +
      failedText(forged));
    const beforeShort = calls.length;
    const short = await verify(tooFew(present({ vct: 'AgentCredential' },
      parties(), holder)), 'AgentCredential');
    t.check(calls.length === beforeShort &&
      countNamed(short, STORED) === 0 && short.ok === false,
      'too few parts do not re-read the relationship',
      'calls ' + (calls.length - beforeShort));
  } finally {
    delegations.live = originalLive;
    issuance.mayUse = originalUse;
    issuer.presentCredential = originalPresent;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'oid4vc_agent_presentation',
  describe: 'OID4VP re-reads a stored agent delegation (#3028)',
  run: run
};
