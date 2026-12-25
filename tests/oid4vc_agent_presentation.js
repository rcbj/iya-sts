// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oid4vc_agent_presentation.js
//
// ===========================================================================
// A PRESENTED AGENT OR DELEGATION CREDENTIAL (#3028) IS WORTH WHAT THE
// REGISTER SAYS NOW. The verifier asks it only after the issuer's signature
// has verified, and only for the two types this service issues. The agent
// policies decide, as for any token of an agent: what the credential says of
// itself, its status included, does not make it live, and a yes grants
// nothing. Any other type keeps the checks it had.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const helpers = require('../common/helpers');
const stsCrypto = require('../common/crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const VcAgent = require('../oid4vc/vc_agent');
const world = require('./tools/agent_authz_world');
const verifier = require('../oid4vc/vc_verifier');

const log = require('bunyan').createLogger({
  name: 'oid4vc_agent_presentation',
  level: process.env.LOG_LEVEL || 'info'
});

const IDENTITY = 'urn:iya:sts:sd-jwt-vc:identity';
const CLIENT = 'urn:sts:client:payroll-app';
const NONCE = 'presentation-nonce-1';
const STORED = 'Stored relationship';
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
  const stamp = process.pid + nodeCrypto.randomBytes(3).toString('hex');
  const dnOf = function (name) {
    return ldap.createUser(name + stamp, { invent: false }).dn;
  };
  const owner = dnOf('vcp-owner-');
  const delegator = dnOf('vcp-delegator-');
  const make = function () {
    const made = agents.act('create', { owner: owner, sponsor: delegator,
      purpose: 'presented' }, 'the-admin');
    agents.act('activate', { id: made.agent.id }, 'the-admin');
    return made.agent;
  };
  const agent = make();
  const another = make();
  const granted = delegations.grant({ delegator: delegator,
    delegate: agent.dn, sponsor: owner, operations: ['read'],
    scopes: ['a.read'],
    heldScopes: ['a.read'], audiences: ['https://a.example'],
    expiresAt: '2099-01-01T00:00:00.000Z' });
  t.check(granted.ok === true, 'precondition: a delegation to the agent',
    JSON.stringify(granted));
  const id = granted.relationship.id;
  const holder = holderKey();
  const aboutAgent = { vct: VcAgent.AGENT_VCT, sub: 'urn:uuid:' + agent.id };
  const aboutBoth = { vct: VcAgent.DELEGATION_VCT,
    sub: 'urn:uuid:' + agent.id, delegation_id: 'urn:uuid:' + id };
  const ask = async function (visible, hidden, change) {
    const made = present(visible, hidden || [], holder);
    return verify(change ? change(made) : made, visible.vct);
  };
  const live = function (result, what) {
    const stored = checkNamed(result, STORED);
    t.check(result.ok === true && stored && stored.ok === true &&
      countNamed(result, STORED) === 1 && noCode(result), what,
    failedText(result) + JSON.stringify(stored));
  };
  const refused = function (result, what) {
    const stored = checkNamed(result, STORED);
    t.check(result.ok === false && stored && stored.ok === false &&
      othersOk(result) && noCode(result), what,
    failedText(result) + JSON.stringify(stored));
  };

  for (const vct of [IDENTITY, VcAgent.AGENT_VCT + ':more',
    'AgentCredential']) {
    const plain = await ask({ vct: vct, sub: 'urn:uuid:' + agent.id });
    t.check(plain.ok === true && countNamed(plain, STORED) === 0,
      vct + ' is not asked about in the register', failedText(plain));
  }
  live(await ask(aboutAgent), 'a live agent\'s credential');
  live(await ask(aboutBoth), 'a live delegation\'s credential');
  refused(await ask(Object.assign({}, aboutAgent,
    { sub: 'urn:uuid:' + agent.id.slice(0, 35) })),
  'a part of an agent\'s id is no agent');
  refused(await ask(Object.assign({}, aboutAgent, { sub: agent.dn })),
    'nor is its distinguished name');
  refused(await ask(Object.assign({}, aboutBoth,
    { sub: 'urn:uuid:' + another.id })),
  'a delegation to another agent is not this one\'s');
  refused(await ask({ vct: VcAgent.DELEGATION_VCT, sub: aboutAgent.sub }),
    'a delegation that is not named is refused');
  refused(await ask({ vct: VcAgent.DELEGATION_VCT, sub: aboutAgent.sub },
    [{ name: 'delegation_id', value: aboutBoth.delegation_id }]),
  'nor is it read from a disclosure');

  // Only the realm's policy changes.
  const k = world.registers();
  try {
    world.editPolicy(k, { lifecycles: 'restricted' });
    refused(await ask(aboutAgent), 'an agent the realm\'s policy refuses');
    refused(await ask(aboutBoth), 'and its delegation');
  } finally {
    world.editPolicy(k);
  }
  live(await ask(aboutBoth), 'the policy permits it again');

  delegations.suspend(id);
  refused(await ask(aboutBoth), 'a suspended delegation');
  live(await ask(aboutAgent), 'the agent itself is still live');
  delegations.resume(id);
  live(await ask(aboutBoth), 'a resumed delegation');
  agents.act('suspend', { id: agent.id }, 'the-admin');
  refused(await ask(aboutAgent), 'a suspended agent');
  refused(await ask(aboutBoth), 'and the delegation to it');
  agents.act('revoke', { id: agent.id }, 'the-admin');
  refused(await ask(aboutAgent), 'a revoked agent');

  const forged = await ask(aboutAgent, [], badSignature);
  const signature = checkNamed(forged, SIGNATURE);
  t.check(forged.ok === false && signature && signature.ok === false &&
    countNamed(forged, STORED) === 0,
  'a bad issuer signature does not reach the register', failedText(forged));
  const short = await ask(aboutAgent, [], tooFew);
  t.check(short.ok === false && countNamed(short, STORED) === 0,
    'nor do too few parts', failedText(short));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'oid4vc_agent_presentation',
  describe: 'a presented agent or delegation credential is read against the ' +
    'agent register again (#3028)',
  run: run
};
