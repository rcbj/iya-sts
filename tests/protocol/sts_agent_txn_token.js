// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_txn_token.js
//
// ===========================================================================
// TRANSACTION TOKENS (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11), OVER HTTP.
//
// In a realm this job creates. A person signs in to a web application, an
// agent exchanges that token for one of the tool's, and the agent or a
// gateway asks for a Transaction Token beside it.
//
//   1. nobody is issued one until a client is bound to an agent host or the
//      realm's policy names it, and a disabled policy refuses;
//   2. what one says, from the server's own records, and what the answer
//      beside it says;
//   3. what the caller adds stays the caller's, and no credential goes in;
//   4. each thing an exchange may get wrong is refused under its own code;
//   5. an ended session, a revoked delegation, a held agent, a suspended
//      agent and a revoked access token are issued none, and replace none;
//   6. a replacement keeps what it must, only narrows, records the chain and
//      is refused after the original's end. Twelve at once are eight;
//   7. it is no access token, no client assertion, no actor token, no
//      subject token, no grant and no hint, at each door by itself;
//   8. the lab's gateway sends it on unchanged beside the tool's access
//      token, over HTTP, and the tool refuses each thing that is wrong;
//   9. an approved action, a payment and one that is not: the tool does what
//      was approved and nothing else;
//  10. a scheduled run signs its own subject token, and gets one only for a
//      person and an action a standing approval covers; one refused at a
//      HIGH risk ends that approval.
//
// `local: true`: the token and its rules are ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const http = require('http');
const HttpStatus = require('../../common/http_status');
const lab = require('../../companion/agent_lab_txn.js');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const soap = require('./wstrust_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_txn_token',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('txn' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const TYPE = exchangeKit.TYPE;
const TXN = TYPE + 'txn_token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const READ = exchangeKit.SCOPE;
const WRITE = 'agw.write';
const BOTH = READ + ' ' + WRITE;
const POLICY = 'transaction-token-issuance';
const REPEAT = 'repeat';
const LONGEST_S = 300;
const SHORTEST_S = 10;
const LIMIT = 8;
const AT_ONCE = 12;
const CHECKS = 152;

const job = kit.counter(log);

// This job's own issuer, as the realm's metadata names it.
let issuer = '';

function parts(token) {
  log.debug('Entering parts().');
  const read = token.split('.').slice(0, 2).map(function (one) {
    return JSON.parse(Buffer.from(one, 'base64url').toString('utf8'));
  });
  log.debug('Leaving parts().');
  return { header: read[0], claims: read[1] };
}

function claimsOf(r) {
  log.debug('Entering claimsOf().');
  assert.ok(exchangeKit.issued(r), r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving claimsOf().');
  return parts(r.json.access_token).claims;
}

// A Transaction Token request of one client's.
function ask(w, client, subject, extra) {
  log.debug('Entering ask(). ' + client);
  const form = Object.assign({ grant_type: EXCHANGE,
    requested_token_type: TXN, audience: issuer, scope: READ,
    subject_token: subject, subject_token_type: TYPE + 'access_token' },
  extra || {});
  // Asked for as the client declares it. The token has the bare name.
  form.scope = form.scope === null ? null : w.named(form.scope);
  Object.keys(form).forEach(function (name) {
    if (form[name] === null) {
      delete form[name];
    }
  });
  log.debug('Leaving ask().');
  return w.token(client, form);
}

function replace(w, client, token, extra) {
  log.debug('Entering replace().');
  log.debug('Leaving replace().');
  return ask(w, client, token, Object.assign({ subject_token_type: TXN },
    extra || {}));
}

function saying(error) {
  log.debug('Entering saying(). ' + error);
  log.debug('Leaving saying().');
  return function (r) {
    return r.status >= HttpStatus.BAD_REQUEST && r.json &&
      r.json.error === error && !r.json.access_token;
  };
}

// One refusal: the OAuth error, no token, no code in the answer, and the
// code in the audit log.
async function refused(what, code, error, fn) {
  log.debug('Entering refused(). ' + what);
  await kit.refusedAs(BASE, code, fn, saying(error));
  job.check(what, function () {});
  log.debug('Leaving refused().');
}

async function setting(key, value) {
  log.debug('Entering setting(). ' + key);
  await kit.admin(BASE, '/config/set', { key: key, value: String(value) });
  log.debug('Leaving setting().');
}

function sleep(ms) {
  log.debug('Entering sleep(). ' + ms);
  log.debug('Leaving sleep().');
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// An agent, and an access token of the tool's that it holds for the person.
async function working(w, name) {
  log.debug('Entering working(). ' + name);
  const agent = await w.agent(name);
  const got = await w.exchange(agent.client, await w.signIn());
  agent.claims = claimsOf(got);
  agent.token = got.json.access_token;
  log.debug('Leaving working().');
  return agent;
}

async function shipsOff(w) {
  log.debug('Entering shipsOff().');
  await kit.admin(BASE, '/applications/add', { application: w.web,
    attribute: 'oauthGrantType', value: EXCHANGE });
  const mine = await w.signIn({ scope: READ });
  await refused('1. with nothing bound and no policy, a client is refused',
    'STS-AGENT-0641', 'unauthorized_client', function () {
      return ask(w, w.web, mine);
    });
  await kit.admin(BASE, '/xacml/create-from-template',
    { template: POLICY, name: POLICY, p_clients: w.web });
  const named = claimsOf(await ask(w, w.web, mine));
  job.check('1. a policy that names it permits it', function () {
    assert.strictEqual(named.sub, parts(mine).claims.sub);
    assert.strictEqual(named.req_wl, w.web);
    assert.ok(!named.tctx.agent && !named.tctx.delegation &&
      !named.tctx.transaction, JSON.stringify(named.tctx));
  });
  await kit.admin(BASE, '/xacml/disable', { name: POLICY });
  await refused('1. a disabled policy refuses it again', 'STS-AGENT-0641',
    'unauthorized_client', function () {
      return ask(w, w.web, mine);
    });
  await kit.admin(BASE, '/xacml/delete', { name: POLICY });
  await refused('1. and so does having none', 'STS-AGENT-0641',
    'unauthorized_client', function () {
      return ask(w, w.web, mine);
    });
  log.debug('Leaving shipsOff().');
}

async function whatItSays(w, agent) {
  log.debug('Entering whatItSays().');
  const r = await ask(w, agent.client, agent.token);
  const claims = claimsOf(r);
  const header = parts(r.json.access_token).header;
  job.check('2. the answer names its type and has no refresh token',
    function () {
      assert.deepStrictEqual(Object.keys(r.json).sort(), ['access_token',
        'expires_in', 'issued_token_type', 'token_type']);
      assert.strictEqual(r.json.token_type, 'N_A');
      assert.strictEqual(r.json.issued_token_type, TXN);
    });
  job.check('2. it is a txntoken+jwt with every claim section 9 requires',
    function () {
      assert.strictEqual(header.typ, 'txntoken+jwt');
      assert.strictEqual(claims.iss, issuer);
      assert.strictEqual(claims.aud, issuer);
      assert.match(claims.txn, /^[0-9a-f-]{36}$/);
      assert.strictEqual(claims.sub, agent.claims.sub);
      assert.strictEqual(claims.scope, READ);
      assert.strictEqual(claims.req_wl, agent.client);
      assert.deepStrictEqual(claims.req_wl_chain, [agent.client]);
      assert.strictEqual(claims.replacements, 0);
    });
  job.check('2. it is short', function () {
    assert.ok(claims.exp - claims.iat <= LONGEST_S);
    assert.strictEqual(claims.exp - claims.iat, r.json.expires_in);
    assert.ok(Math.abs(claims.iat - Date.now() / 1000) < 60);
  });
  const hosts = await kit.call('GET', BASE +
    '/admin-api/agent-hosts?q=' + encodeURIComponent(claims.tctx.host));
  job.check('2. its context is the register\'s: session, delegation, ' +
    'agent, host and risk', function () {
    assert.strictEqual(claims.tctx.session, agent.claims.sessionId);
    assert.strictEqual(claims.tctx.delegation, agent.delegation);
    assert.strictEqual(claims.tctx.agent, agent.urn);
    assert.strictEqual(claims.tctx.risk, 'LOW');
    assert.deepStrictEqual(claims.tctx.audience, [w.audience]);
    assert.ok(claims.tctx.host && hosts.text.indexOf(claims.tctx.host) >= 0);
  });
  const said = Buffer.from(r.json.access_token.split('.')[1], 'base64url')
    .toString('utf8');
  job.check('2. the access token is not inside it', function () {
    assert.ok(said.indexOf(agent.token) < 0);
    assert.ok(said.indexOf(agent.token.split('.')[2]) < 0);
    assert.ok(!/eyJ[A-Za-z0-9_-]+\./.test(said), said);
  });
  const second = claimsOf(await ask(w, agent.client, agent.token));
  job.check('2. another transaction of the session has another txn',
    function () {
      assert.notStrictEqual(second.txn, claims.txn);
      assert.strictEqual(second.tctx.session, claims.tctx.session);
    });
  const its = function (one) {
    return one.detail && one.detail.txn === claims.txn;
  };
  const rows = await kit.auditRows(BASE, 'per=200' +
    '&action=agent.transaction-token.issued', function (all) {
    return all.some(its);
  });
  const row = rows.rows.filter(its)[0];
  job.check('2. the audit log has the txn beside the session, and not the ' +
    'token', function () {
    assert.ok(row, 'no row for ' + claims.txn);
    assert.strictEqual(row.detail.sessionId, claims.tctx.session);
    assert.ok(rows.text.indexOf(r.json.access_token.split('.')[2]) < 0);
  });
  log.debug('Leaving whatItSays().');
}

async function whatTheCallerAdds(w, agent) {
  log.debug('Entering whatTheCallerAdds().');
  const mine = { session: 'mine', delegation: 'mine', approval: 'mine',
    risk: 'NONE', transaction: { operation: 'pay', payee: 'Mallory Ltd' },
    order: { lines: [1, 2] } };
  const claims = claimsOf(await ask(w, agent.client, agent.token, {
    request_details: JSON.stringify(mine),
    request_context: JSON.stringify({ req_ip: '192.0.2.7' }) }));
  job.check('3. request_details overrides nothing the server says',
    function () {
      assert.strictEqual(claims.tctx.session, agent.claims.sessionId);
      assert.strictEqual(claims.tctx.delegation, agent.delegation);
      assert.strictEqual(claims.tctx.risk, 'LOW');
      assert.strictEqual(claims.tctx.approval, undefined);
      assert.strictEqual(claims.tctx.transaction, undefined);
    });
  job.check('3. and is carried as what was requested', function () {
    assert.deepStrictEqual(claims.tctx.requested, mine);
    assert.deepStrictEqual(claims.rctx.requested, { req_ip: '192.0.2.7' });
  });
  const origin = JSON.stringify({ sts_origin: {
    iss: 'https://elsewhere.example', sub: 'somebody' } });
  const here = claimsOf(await ask(w, agent.client, agent.token, {
    request_details: origin, request_context: origin,
    sts_origin: origin }));
  job.check('3. and work that began here cannot be made to say it began ' +
    'elsewhere', function () {
    assert.strictEqual(here.sts_origin, undefined);
    assert.strictEqual(here.tctx.sts_origin, undefined);
  });
  const wrong = {
    'the access token': { note: 'with ' + agent.token },
    'the client\'s secret': { note: w.secrets[agent.client] },
    'a member named as a credential': { api_key: 'x' },
    'a header value': { sent: 'Bearer abc' },
    'more than 4096 bytes': { note: 'x'.repeat(4096) },
    'a list': ['x']
  };
  for (const name of Object.keys(wrong)) {
    await refused('3. ' + name + ' in request_details is refused',
      'STS-AGENT-0651', 'invalid_request', function () {
        return ask(w, agent.client, agent.token,
          { request_details: JSON.stringify(wrong[name]) });
      });
  }
  await refused('3. and so is one in request_context', 'STS-AGENT-0651',
    'invalid_request', function () {
      return ask(w, agent.client, agent.token,
        { request_context: JSON.stringify({ note: agent.token }) });
    });
  log.debug('Leaving whatTheCallerAdds().');
}

async function refusals(w, agent, stranger) {
  log.debug('Entering refusals().');
  const go = function (extra) {
    return function () {
      return ask(w, agent.client, agent.token, extra);
    };
  };
  const cases = [
    ['a refresh token by its type', '0642', 'invalid_request',
     go({ subject_token_type: TYPE + 'refresh_token' })],
    ['an ID Token by its type', '0642', 'invalid_request',
     go({ subject_token_type: TYPE + 'id_token' })],
    ['a SAML assertion', '0642', 'invalid_request',
     go({ subject_token_type: TYPE + 'saml2' })],
    ['an unsigned JSON subject', '0642', 'invalid_request',
     go({ subject_token_type: TYPE + 'unsigned_json',
          subject_token: JSON.stringify({ sub: agent.claims.sub }) })],
    ['a request with no subject token type', '0642', 'invalid_request',
     go({ subject_token_type: null })],
    ['an actor token', '0650', 'invalid_request',
     go({ actor_token: agent.token,
          actor_token_type: TYPE + 'access_token' })],
    ['authorization_details', '0650', 'invalid_request',
     go({ authorization_details: '[]' })],
    ['no audience', '0649', 'invalid_target', go({ audience: null })],
    ['a tool as the audience', '0649', 'invalid_target',
     go({ audience: w.audience })],
    ['no scope', '0648', 'invalid_scope', go({ scope: null })],
    ['an access token whose signature was changed', '0644',
     'invalid_request', go({ subject_token: agent.token.slice(0, -6) +
       'AAAAAA' })],
    ['another client\'s access token', '0652', 'invalid_request',
     function () {
       return ask(w, stranger.client, agent.token);
     }]
  ];
  for (const one of cases) {
    await refused('4. ' + one[0] + ' is refused', 'STS-AGENT-' + one[1],
                  one[2], one[3]);
  }
  // Two audiences, which one form object cannot say.
  const two = new URLSearchParams({ grant_type: EXCHANGE,
    client_id: agent.client, client_secret: w.secrets[agent.client],
    requested_token_type: TXN, scope: w.scope, subject_token: agent.token,
    subject_token_type: TYPE + 'access_token', audience: issuer });
  two.append('audience', w.audience);
  await refused('4. the realm and a tool as two audiences are refused',
    'STS-AGENT-0649', 'invalid_target', function () {
      return kit.call('POST', BASE + '/oauth2/token', two);
    });
  // A token with less than the delegation: one scope of the two.
  const less = await w.exchange(agent.client, await w.signIn(),
                                { scope: READ });
  assert.strictEqual(claimsOf(less).scope, READ);
  await refused('4. a scope the subject token has not is refused',
    'STS-AGENT-0648', 'invalid_scope', function () {
      return ask(w, agent.client, less.json.access_token, { scope: BOTH });
    });
  // The client's own token, which was granted no scope.
  const own = await w.token(agent.client,
    { grant_type: 'client_credentials' });
  assert.strictEqual(claimsOf(own).scope, undefined);
  await refused('4. a subject token whose scope is not known is refused',
    'STS-AGENT-0647', 'invalid_scope', function () {
      return ask(w, agent.client, own.json.access_token);
    });
  log.debug('Leaving refusals().');
}

// A real refresh token and a real ID Token, each called an access token. The
// type parameter says nothing about what a token is.
async function mislabelled(w) {
  log.debug('Entering mislabelled().');
  const tokens = await w.signIn({ scope: 'openid ' + READ, whole: true });
  assert.ok(tokens.refresh_token && tokens.id_token,
            Object.keys(tokens).join(', '));
  for (const name of ['refresh_token', 'id_token']) {
    await refused('4. a real ' + name + ' called an access token is refused',
      'STS-AGENT-0644', 'invalid_request', function () {
        return ask(w, w.web, tokens[name]);
      });
  }
  log.debug('Leaving mislabelled().');
}

// An authenticated client is required even in development, where the token
// endpoint lets one with a wrong or absent secret go on.
async function whoAsks(w, agent) {
  log.debug('Entering whoAsks().');
  const sent = { grant_type: EXCHANGE, client_id: agent.client,
    requested_token_type: TXN, audience: issuer, scope: w.scope,
    subject_token: agent.token, subject_token_type: TYPE + 'access_token' };
  for (const secret of ['', 'not-the-secret']) {
    const r = await kit.call('POST', BASE + '/oauth2/token',
      new URLSearchParams(Object.assign({}, sent,
        secret ? { client_secret: secret } : {})));
    job.check('4. a client with ' + (secret ? 'a wrong' : 'no') +
      ' secret is refused', function () {
      assert.ok(r.status >= HttpStatus.BAD_REQUEST && !r.json.access_token,
        r.status + ' ' + r.text.slice(0, 300));
      assert.ok(['invalid_client', 'unauthorized_client']
        .indexOf(r.json.error) >= 0, r.text.slice(0, 300));
      assert.ok(r.text.indexOf('STS-') < 0, r.text);
    });
  }
  log.debug('Leaving whoAsks().');
}

// Writes the realm's policy about agents from its template again.
async function agentPolicy(denied) {
  log.debug('Entering agentPolicy(). ' + denied);
  await kit.admin(BASE, '/xacml/create-from-template',
    { template: 'agent-authorization', name: 'agent-authorization',
      p_deniedOperations: denied });
  log.debug('Leaving agentPolicy().');
}

// Each way the ground goes from under a token. The gateway asks, so that an
// agent whose own client may no longer sign in is not refused for that.
async function ended(w, gateway) {
  log.debug('Entering ended().');
  let held = '';
  const hosts = async function (client) {
    const r = await kit.call('GET', BASE +
      '/admin-api/agent-hosts?q=' + encodeURIComponent(client));
    return (r.json.rows || r.json.hosts || []).filter(function (one) {
      return JSON.stringify(one).indexOf(client) >= 0;
    })[0].id;
  };
  const ways = {
    'a terminated session': ['0092', '0352', function (one) {
      return kit.admin(BASE, '/agent-sessions/terminate',
                       { id: one.claims.sessionId });
    }],
    'a revoked delegation': ['0077', '0077', function (one) {
      return kit.admin(BASE, '/agent-delegations/revoke',
                       { id: one.delegation });
    }],
    // Its delegations are suspended with it, and are read first.
    'a suspended agent': ['0072', '0072', function (one) {
      return kit.admin(BASE, '/agents/suspend', { id: one.id });
    }],
    'a revoked access token': ['0646', '0646', async function (one) {
      const r = await w.token(one.client, { token: one.token },
                              '/oauth2/revoke');
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
    }],
    'an agents\' policy that denies': ['0122', '0122', function () {
      return agentPolicy('issue, renew');
    }],
    'a restriction hold': ['0223', '0223', async function (one) {
      held = await kit.hold(BASE, w.dn, await hosts(one.client));
    }]
  };
  for (const name of Object.keys(ways)) {
    const agent = await working(w, 'e' + Object.keys(ways).indexOf(name));
    const good = await ask(w, gateway, agent.token);
    job.check('5. before ' + name + ' the gateway is issued one',
      function () {
        assert.strictEqual(claimsOf(good).tctx.agent, agent.urn);
        assert.strictEqual(claimsOf(good).rctx.client, agent.client);
      });
    await ways[name][2](agent);
    await refused('5. after it, none is issued', 'STS-AGENT-' +
      ways[name][0], 'invalid_request', function () {
        return ask(w, gateway, agent.token);
      });
    await refused('5. and the one it had is not replaced', 'STS-AGENT-' +
      ways[name][1], 'invalid_request', function () {
        return replace(w, gateway, good.json.access_token);
      });
    if (ways[name][1] === '0122') {
      await agentPolicy('');
      const after = await replace(w, gateway, good.json.access_token);
      job.check('5. until the policy permits it again', function () {
        claimsOf(after);
      });
    }
  }
  await kit.admin(BASE, '/agent-holds/restore', { holdId: held });
  log.debug('Leaving ended().');
}

async function replacements(w, agent, gateway) {
  log.debug('Entering replacements().');
  const first = await ask(w, agent.client, agent.token, { scope: BOTH,
    request_details: JSON.stringify({ order: 7 }) });
  const before = claimsOf(first);
  const second = await replace(w, gateway, first.json.access_token);
  const after = claimsOf(second);
  job.check('6. a replacement keeps txn, sub, aud and both contexts',
    function () {
      ['iss', 'txn', 'sub', 'aud', 'tctx', 'rctx'].forEach(function (name) {
        assert.deepStrictEqual(after[name], before[name], name);
      });
    });
  job.check('6. it narrows the scope and records who asked, in order',
    function () {
      assert.strictEqual(before.scope, BOTH);
      assert.strictEqual(after.scope, READ);
      assert.strictEqual(after.req_wl, gateway);
      assert.deepStrictEqual(after.req_wl_chain, [agent.client, gateway]);
      assert.strictEqual(after.replacements, 1);
    });
  job.check('6. and does not outlive the original', function () {
    assert.ok(after.exp <= before.exp);
  });
  await refused('6. a scope the original had and this one has not is ' +
    'refused', 'STS-AGENT-0648', 'invalid_scope', function () {
      return replace(w, gateway, second.json.access_token, { scope: BOTH });
    });
  await refused('6. a replacement does not change the context',
    'STS-AGENT-0661', 'invalid_request', function () {
      return replace(w, gateway, second.json.access_token,
                     { request_details: '{"order":8}' });
    });
  await refused('6. one whose signature was changed is not replaced',
    'STS-AGENT-0644', 'invalid_request', function () {
      return replace(w, gateway,
        second.json.access_token.slice(0, -6) + 'AAAAAA');
    });
  await refused('6. an access token is not replaced as one',
    'STS-AGENT-0644', 'invalid_request', function () {
      return replace(w, agent.client, agent.token);
    });

  // Of the same token, and of the one that replaced it: one count for both.
  const many = await Promise.all(Array.from({ length: AT_ONCE },
    function (_, i) {
      return replace(w, gateway, (i % 2 ? first : second).json.access_token);
    }));
  const won = many.filter(exchangeKit.issued).map(claimsOf);
  job.check('6. twelve replacements at once stop at the limit',
    function () {
      assert.strictEqual(won.length, LIMIT - 1, many.map(function (r) {
        return r.status + ' ' + (r.json.error || 'issued');
      }).join(', '));
      assert.deepStrictEqual(won.map(function (one) {
        return one.replacements;
      }).sort(), Array.from({ length: LIMIT - 1 }, function (_, i) {
        return i + 2;
      }));
    });
  await refused('6. and the next is refused', 'STS-AGENT-0655',
    'invalid_request', function () {
      return replace(w, gateway, first.json.access_token);
    });
  await kit.admin(BASE, '/xacml/create-from-template',
    { template: POLICY, name: POLICY, p_maximumReplacements: '0' });
  const none = await ask(w, agent.client, agent.token);
  await refused('6. a policy that allows no replacement makes none',
    'STS-AGENT-0655', 'invalid_request', function () {
      return replace(w, gateway, none.json.access_token);
    });
  await kit.admin(BASE, '/xacml/delete', { name: POLICY });

  await setting('agents.transactionTokenLifetimeS', SHORTEST_S);
  const brief = await ask(w, agent.client, agent.token);
  const claims = claimsOf(brief);
  const half = claimsOf(await replace(w, gateway, brief.json.access_token));
  job.check('6. the lifetime is the setting\'s, and a replacement\'s end ' +
    'is the original\'s', function () {
    assert.strictEqual(brief.json.expires_in, SHORTEST_S);
    assert.ok(half.exp <= claims.exp);
  });
  await sleep(claims.exp * 1000 - Date.now() + 1500);
  await refused('6. once the original has expired it is not replaced',
    'STS-AGENT-0645', 'invalid_request', function () {
      return replace(w, gateway, brief.json.access_token);
    });
  await setting('agents.transactionTokenLifetimeS', LONGEST_S);
  log.debug('Leaving replacements().');
  return brief.json.access_token;
}

// An access token that ends in half a minute: good for one until then.
async function expiredSubject(w, agent) {
  log.debug('Entering expiredSubject().');
  const person = await w.signIn();
  await setting('oauth2.accessTokenTtlS', 30);
  let short = null;
  try {
    short = await w.exchange(agent.client, person, { scope: READ });
  } finally {
    await setting('oauth2.accessTokenTtlS', 3600);
  }
  const claims = claimsOf(short);
  const before = claimsOf(await ask(w, agent.client,
                                    short.json.access_token));
  job.check('6. an access token about to end is a subject token until it ' +
    'does', function () {
    assert.ok(claims.exp - claims.iat <= 30, JSON.stringify(claims));
    assert.strictEqual(before.sub, claims.sub);
  });
  await sleep(claims.exp * 1000 - Date.now() + 1500);
  await refused('6. an access token that has expired is refused',
    'STS-AGENT-0645', 'invalid_request', function () {
      return ask(w, agent.client, short.json.access_token);
    });
  log.debug('Leaving expiredSubject().');
}

// Every place a token of this realm's is read, one by one. Each is first
// opened to the caller as far as this job can, so that only the kind of
// token is wrong.
async function doors(w, agent) {
  log.debug('Entering doors().');
  // A client that authenticates with an assertion and nothing else.
  const keyed = 'agw-keyed-' + w.stamp;
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const itself = 'https://' + keyed + '.example.com/';
  await w.application(keyed, { oauthGrantType: ['client_credentials'],
    oauthAudience: [itself], wstrustAppliesTo: [itself],
    oauthTokenEndpointAuthMethod: 'private_key_jwt',
    oauthJwks: JSON.stringify({ keys: [Object.assign(
      pair.publicKey.export({ format: 'jwk' }),
      { kid: 'job', use: 'sig', alg: 'ES256' })] }) });
  const txn = (await ask(w, agent.client, agent.token)).json.access_token;
  await setting('uma.enabled', true);
  await setting('vcApi.enabled', true);
  await setting('oauth2.deviceAuthorization', true);
  await setting('authzen.callerAuthentication', 'bearer');
  const bearer = [
    ['UserInfo', 'GET', '/oauth2/userinfo'],
    ['grant management', 'GET', '/oauth2/grants/none'],
    ['the management API', 'GET', '/admin-api/applications'],
    ['the agent register', 'GET', '/admin-api/agents'],
    ['the delegation register', 'GET', '/admin-api/agent-delegations'],
    ['the session register', 'GET', '/admin-api/agent-sessions'],
    ['the host register', 'GET', '/admin-api/agent-hosts'],
    ['the holds', 'GET', '/admin-api/agent-holds'],
    ['the evidence', 'POST', '/admin-api/agent-evidence/reveal', {}],
    ['the standing approvals', 'POST', '/admin-api/agent-standing/revoke',
     { id: 'none' }],
    ['the account API', 'GET', '/account-api/agent-delegations'],
    ['the reports API', 'GET', '/report-api/catalog'],
    ['SCIM', 'GET', '/scim/v2/Users'],
    ['Shared Signals', 'GET', '/ssf/stream'],
    ['credential issuance', 'POST', '/oid4vci/credential',
     { credential_configuration_id: 'none' }],
    ['the W3C VC API', 'GET', '/vc-api/issuers'],
    ['a remote PEP\'s policies', 'GET', '/xacml/pep/policies'],
    ['the UMA protection API', 'POST', '/uma/perm',
     { resource_id: 'none', resource_scopes: [] }],
    ['AuthZEN', 'POST', '/access/v1/evaluation',
     { subject: { type: 'user', id: 'x' }, action: { name: 'read' },
       resource: { type: 'x', id: 'x' } }]
  ];
  const answers = [];
  for (const door of bearer) {
    answers.push(await kit.call(door[1], BASE + door[2], door[3],
                                { Authorization: 'Bearer ' + txn }));
  }
  const all = answers.map(function (r, i) {
    return bearer[i][0] + ' ' + r.status;
  }).join(', ');
  answers.forEach(function (r, i) {
    job.check('7. it is no access token at ' + bearer[i][0], function () {
      assert.ok(r.status === HttpStatus.UNAUTHORIZED ||
        r.status === HttpStatus.FORBIDDEN,
      all + ' ' + r.text.slice(0, 300));
      assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
    });
  });
  await setting('authzen.callerAuthentication', 'mtls');

  const introspect = async function (token) {
    const r = await w.token(agent.client, { token: token },
                            '/oauth2/introspect');
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    return r.json;
  };
  const read = await introspect(txn);
  const known = await introspect(agent.token);
  job.check('7. introspection calls it inactive, beside an active access ' +
    'token', function () {
    assert.deepStrictEqual(read, { active: false });
    assert.strictEqual(known.active, true);
  });

  const assertion = function (said, path, form) {
    return kit.call('POST', BASE + (path || '/oauth2/token'),
      new URLSearchParams(Object.assign({ client_id: keyed,
        client_assertion: said, client_assertion_type:
          'urn:ietf:params:oauth:client-assertion-type:jwt-bearer' },
      form || { grant_type: 'client_credentials' })));
  };
  // This realm's own names a person, so it names two clients.
  await refused('7. it is no client assertion', 'STS-OAUTH-0677',
    'invalid_client', function () {
      return assertion(txn);
    });
  const mineToo = function (typ) {
    const at = Math.floor(Date.now() / 1000);
    return signed(pair.privateKey, { iss: keyed, sub: keyed, aud: issuer,
      iat: at, exp: at + 60, jti: crypto.randomUUID() }, { typ: typ });
  };
  await refused('7. nor is one the client signed about itself',
    'STS-AGENT-0657', 'invalid_client', function () {
      return assertion(mineToo('txntoken+jwt'));
    });
  await refused('7. nor at the pushed authorization request endpoint',
    'STS-AGENT-0657', 'invalid_client', function () {
      return assertion(mineToo('txntoken+jwt'), '/oauth2/par',
                       { response_type: 'code' });
    });
  // In development anybody may introspect, so the endpoint asked is one that
  // reads the client's credential in every mode.
  const device = [];
  for (const typ of ['txntoken+jwt', 'JWT']) {
    device.push(await assertion(mineToo(typ), '/oauth2/device_authorization',
                                { scope: w.scope }));
  }
  job.check('7. nor for a device code, where the ordinary one is', function () {
    assert.deepStrictEqual(device.map(function (one) {
      return one.status + ' ' + one.json.error;
    }), [HttpStatus.UNAUTHORIZED + ' invalid_client',
         HttpStatus.BAD_REQUEST + ' unauthorized_client']);
  });
  const plain = await assertion(mineToo('JWT'));
  job.check('7. which is good without that type', function () {
    assert.ok(plain.json.access_token, plain.status + ' ' + plain.text);
  });
  const BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
  await kit.admin(BASE, '/applications/add', { application: w.web,
    attribute: 'oauthGrantType', value: BEARER });
  await refused('7. it is no authorization grant', 'STS-AGENT-0657',
    'invalid_grant', function () {
      return w.token(w.web, { assertion: txn, grant_type: BEARER });
    });
  const mine = await w.signIn();
  for (const type of ['access_token', 'jwt', 'id_token']) {
    await refused('7. it is no actor token, called ' + type,
      'STS-AGENT-0657', 'invalid_request', function () {
        return w.exchange(agent.client, mine, { actor_token: txn,
          actor_token_type: TYPE + type });
      });
    await refused('7. nor the subject of an ordinary exchange, called ' +
      type, 'STS-AGENT-0657', 'invalid_request', function () {
        return w.exchange(agent.client, txn,
          { subject_token_type: TYPE + type });
      });
  }
  await refused('7. nor as what it is', 'STS-AGENT-0657', 'invalid_request',
    function () {
      return w.exchange(agent.client, txn, { subject_token_type: TXN });
    });
  const renewed = await w.token(w.web, { grant_type: 'refresh_token',
                                         refresh_token: txn });
  job.check('7. it is no refresh token', function () {
    assert.strictEqual(renewed.json.error, 'invalid_grant', renewed.text);
    assert.strictEqual(renewed.json.access_token, undefined);
  });
  const hint = await kit.call('GET', BASE + '/oauth2/logout?id_token_hint=' +
    txn);
  job.check('7. it is no id_token_hint', function () {
    assert.strictEqual(hint.status, HttpStatus.BAD_REQUEST,
      hint.status + ' ' + hint.text.slice(0, 300));
  });
  const ws = async function (token) {
    const r = await fetch(BASE + '/sts', { method: 'POST',
      headers: { 'Content-Type': 'application/soap+xml',
                 Accept: 'application/soap+xml' },
      body: soap.rstWith('<wsse:BinarySecurityToken ValueType="' +
        TYPE + 'jwt">' + token + '</wsse:BinarySecurityToken>',
      TYPE + 'jwt', w.audience, '', '') });
    return { status: r.status, text: await r.text() };
  };
  await kit.admin(BASE, '/applications/add', { application: w.tool,
    attribute: 'wstrustAppliesTo', value: w.audience });
  const credential = await ws(txn);
  // Addressed to the client that presents it, as product mode asks.
  const held = await assertion(mineToo('JWT'), '',
    { grant_type: 'client_credentials', resource: itself });
  const own = await ws(held.json.access_token);
  job.check('7. it is no WS-Trust credential, where a client\'s token is',
    function () {
      assert.ok(/Fault>/.test(credential.text) &&
        !/RequestedSecurityToken>/.test(credential.text),
      credential.text.slice(0, 500));
      assert.ok(/RequestedSecurityToken>/.test(own.text),
        held.text.slice(0, 200) + own.text.slice(0, 700));
    });
  log.debug('Leaving doors().');
}

// The tool, and the gateway in front of it, on sockets of their own. The
// caller sends the gateway both tokens it was issued; the gateway sends the
// tool the lab's two headers.
async function listening(handler) {
  log.debug('Entering listening().');
  const server = http.createServer(function (req, res) {
    let body = '';
    req.on('data', function (chunk) {
      body += chunk;
    });
    req.on('end', function () {
      handler(req, body ? JSON.parse(body) : {}).then(function (out) {
        res.writeHead(out.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(out.body));
      }).catch(function (e) {
        log.debug('Caught in listening(): ' + e.message);
        res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
        res.end(JSON.stringify({ reason: e.message }));
      });
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  log.debug('Leaving listening().');
  return { url: 'http://127.0.0.1:' + server.address().port,
           close: function () {
             server.close();
           } };
}

async function laboratory(w, needsApproval) {
  log.debug('Entering laboratory().');
  const jwks = (await kit.call('GET', BASE + '/oauth2/jwks')).json;
  const seen = [];
  const tool = new lab.TransactionTool({ issuer: issuer,
    trustDomain: issuer, audience: w.audience, scope: READ,
    needsApproval: needsApproval, keys: async function () {
      return jwks;
    } });
  const served = await listening(async function (req, action) {
    seen.push(req.headers);
    const out = await tool.decide(req.headers, action);
    return { status: out.ok ? HttpStatus.OK : out.status, body: out };
  });
  const gateway = await listening(async function (req, call) {
    const r = await fetch(served.url, { method: 'POST',
      headers: lab.forward(call.access, call.txn),
      body: JSON.stringify(call.action) });
    return { status: r.status, body: await r.json() };
  });
  log.debug('Leaving laboratory().');
  return { seen: seen, call: async function (access, txn, action) {
    const r = await fetch(gateway.url, { method: 'POST',
      body: JSON.stringify({ access: access, txn: txn, action: action }) });
    return { status: r.status, body: await r.json() };
  }, straight: async function (headers, action) {
    const r = await fetch(served.url, { method: 'POST', headers: headers,
      body: JSON.stringify(action) });
    return { status: r.status, body: await r.json() };
  }, close: function () {
    served.close();
    gateway.close();
  } };
}

function stops(r, reason, what) {
  log.debug('Entering stops().');
  job.check(what, function () {
    assert.ok(r.status === HttpStatus.UNAUTHORIZED ||
      r.status === HttpStatus.FORBIDDEN, JSON.stringify(r));
    assert.ok(r.body.reason.indexOf(reason) >= 0, JSON.stringify(r));
  });
  log.debug('Leaving stops().');
}

// An access token of an agent of the same person's, for another tool.
async function elsewhere(w) {
  log.debug('Entering elsewhere().');
  const second = 'agw-second-' + w.stamp;
  const audience = 'https://' + second + '.example.com';
  const agent = await w.agent('second-user', true);
  await w.application(second, { oauthAudience: [audience],
    appAllowedToActOnBehalfOf: [w.web, agent.client] });
  await kit.admin(BASE, '/applications/add', { application: agent.client,
    attribute: 'appAllowedToDelegateTo', value: second });
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: ['openid'],
    heldScopes: ['openid'], audiences: [audience] });
  const got = await w.exchange(agent.client, await w.signIn(),
    { resource: audience, scope: 'openid' });
  assert.deepStrictEqual([].concat(claimsOf(got).aud), [audience]);
  log.debug('Leaving elsewhere().');
  return got.json.access_token;
}

async function atTheTool(w, agent, stale) {
  log.debug('Entering atTheTool().');
  const at = await laboratory(w, false);
  try {
    const txn = (await ask(w, agent.client, agent.token)).json.access_token;
    const action = { operation: 'read', resource: w.audience + 'files' };
    const done = await at.call(agent.token, txn, action);
    job.check('8. the tool acts on the two together', function () {
      assert.strictEqual(done.status, HttpStatus.OK, JSON.stringify(done));
      assert.strictEqual(done.body.txn, parts(txn).claims.txn);
    });
    job.check('8. the Txn-Token header is the token as it was issued, ' +
      'beside the access token', function () {
      assert.strictEqual(at.seen[0]['txn-token'], txn);
      assert.strictEqual(at.seen[0].authorization, 'Bearer ' + agent.token);
    });
    const bad = parts(txn);
    bad.claims.scope = BOTH;
    const forged = txn.split('.')[0] + '.' + Buffer.from(
      JSON.stringify(bad.claims)).toString('base64url') + '.' +
      txn.split('.')[2];
    stops(await at.call(agent.token, forged, action), 'signature',
      '8. a changed Transaction Token is refused');
    stops(await at.call(agent.token, stale, action), 'expired',
      '8. an expired one is refused');
    stops(await at.call(agent.token, '', action), 'no Transaction Token',
      '8. an access token alone is refused');
    stops(await at.call(txn, txn, action), 'no access token',
      '8. a Transaction Token is not the access token');
    stops(await at.call(agent.token, agent.token, action),
      'no Transaction Token',
      '8. and an access token is not the Transaction Token');
    stops(await at.straight({ authorization: 'Bearer ' + agent.token,
      'txn-token': txn + ', ' + txn }, action), 'not one',
    '8. two of them are refused');
    stops(await at.call(await elsewhere(w), txn, action),
      'another tool',
      '8. an access token addressed to another tool is refused');
    const other = await working(w, 'other');
    stops(await at.call(other.token, txn, action), 'one delegation',
      '8. another agent\'s access token beside it is refused');
    const strange = new lab.TransactionTool({ issuer: issuer,
      trustDomain: 'https://another.example', audience: w.audience,
      scope: READ, keys: async function () {
        return (await kit.call('GET', BASE + '/oauth2/jwks')).json;
      } });
    const out = await strange.decide(lab.forward(agent.token, txn), action);
    job.check('8. a tool of another trust domain refuses it', function () {
      assert.strictEqual(out.ok, false);
      assert.ok(out.reason.indexOf('another trust domain') >= 0, out.reason);
    });
  } finally {
    at.close();
  }
  log.debug('Leaving atTheTool().');
}

let transactions = 0;

function detailOf(changed) {
  log.debug('Entering detailOf().');
  transactions += 1;
  log.debug('Leaving detailOf().');
  return Object.assign({ type: 'agent_transaction',
    transaction_id: 'txn-' + transactions }, changed);
}

function answer(portal, action, id, extra) {
  log.debug('Entering answer(). ' + action);
  log.debug('Leaving answer().');
  return portal.api('POST', '/account-api/agent-approvals',
                    Object.assign({ action: action, id: id }, extra || {}));
}

// An agent that acts only on an approval.
async function careful(w, name, extra) {
  log.debug('Entering careful(). ' + name);
  const agent = await w.agent(name, true);
  agent.delegation = (await kit.delegate(BASE, w.dn, agent.urn, w.dn, {
    scopes: [w.scope], heldScopes: [w.scope], audiences: [w.audience],
    approval: 'ciba', operations: ['delete', 'pay'] })).id;
  if (extra) {
    await kit.admin(BASE, '/agents/setApprovalPolicy',
      { id: agent.id, policy: REPEAT });
  }
  log.debug('Leaving careful().');
  return agent;
}

// The access token for one action, once the person has approved it.
async function approved(w, alice, agent, detail, extra) {
  log.debug('Entering approved(). ' + detail.transaction_id);
  const subject = await w.signIn();
  const go = function () {
    return w.exchange(agent.client, subject, { scope: READ,
      authorization_details: JSON.stringify([detail]) });
  };
  const waits = await go();
  assert.strictEqual(waits.json.error, 'authorization_pending', waits.text);
  const page = await alice.page('/portal/agent-approvals');
  const row = page.json.rows.filter(function (one) {
    return one.transactionId === detail.transaction_id;
  })[0];
  assert.ok(row, 'the request is not in the portal');
  const said = await answer(alice, 'approve', row.id, extra);
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const got = await go();
  claimsOf(got);
  log.debug('Leaving approved().');
  return { token: got.json.access_token, approval: row.id };
}

async function approvals(w, alice, gateway) {
  log.debug('Entering approvals().');
  const agent = await careful(w, 'careful');
  const at = await laboratory(w, true);
  try {
    const files = { operation: 'delete', resource: w.audience + 'exports',
      details: { reason: 'expired', megabytes: '500' } };
    const invoice = { operation: 'pay', resource: w.audience + 'accounts/1',
      payee: 'Acme Ltd', amount: '125.00', currency: 'EUR' };
    const wrong = [
      [files, [{ operation: 'archive' }, { resource: w.audience + 'all' },
        { details: { reason: 'expired', megabytes: '501' } },
        { details: { reason: 'expired' } },
        { details: { reason: 'expired', megabytes: '500', all: 'yes' } }]],
      [invoice, [{ payee: 'Mallory Ltd' }, { amount: '125.01' },
        { currency: 'USD' }, { details: { note: 'added' } }]]
    ];
    for (const one of wrong) {
      const action = one[0];
      const detail = detailOf(Object.assign({}, action, {
        actions: [action.operation], identifier: action.resource }));
      delete detail.operation;
      delete detail.resource;
      const had = await approved(w, alice, agent, detail);
      // What the caller says about the action is not what is carried.
      const claims = await ask(w, gateway, had.token, { request_details:
        JSON.stringify({ transaction: { payee: 'Mallory Ltd' } }) });
      const txn = claims.json.access_token;
      const tctx = claimsOf(claims).tctx;
      job.check('9. ' + action.operation + ': the approval and what was ' +
        'approved are in it, from the record', function () {
        assert.strictEqual(tctx.approval, had.approval);
        assert.deepStrictEqual(tctx.transaction,
          Object.assign({ id: detail.transaction_id }, action));
        assert.strictEqual(tctx.transaction.payee, action.payee);
      });
      const done = await at.call(had.token, txn, action);
      job.check('9. ' + action.operation + ': the tool does what was ' +
        'approved', function () {
        assert.strictEqual(done.status, HttpStatus.OK, JSON.stringify(done));
      });
      for (const changed of one[1]) {
        stops(await at.call(had.token, txn,
          Object.assign({}, action, changed)), 'not the approved one',
        '9. ' + action.operation + ': and not ' + JSON.stringify(changed));
      }
      const next = claimsOf(await replace(w, gateway, txn));
      job.check('9. ' + action.operation + ': a replacement carries it ' +
        'unchanged', function () {
        assert.deepStrictEqual(next.tctx, tctx);
      });
    }
    // The same agent for a tool that needs an approval, on a token of an
    // agent whose delegation asks for none.
    const free = await working(w, 'free');
    const plain = await ask(w, gateway, free.token);
    claimsOf(plain);
    stops(await at.call(free.token, plain.json.access_token, files),
      'nobody approved', '9. an action nobody approved is refused');
  } finally {
    at.close();
  }
  log.debug('Leaving approvals().');
}

function signed(key, claims, header) {
  log.debug('Entering signed().');
  const body = [Object.assign({ alg: 'ES256', kid: 'job', typ: 'JWT' },
                              header || {}), claims].map(function (one) {
    return Buffer.from(JSON.stringify(one)).toString('base64url');
  }).join('.');
  log.debug('Leaving signed().');
  return body + '.' + crypto.sign('sha256', Buffer.from(body),
    { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
}

async function scheduled(w, alice, keys) {
  log.debug('Entering scheduled().');
  await kit.admin(BASE, '/xacml/create-from-template',
    { template: 'agent-approval', name: REPEAT, p_personChooses: 'yes',
      p_administratorChooses: 'yes', p_maxDays: '90', p_maxRuns: '3' });
  const agent = await careful(w, 'nightly', true);
  const jwk = Object.assign(keys.publicKey.export({ format: 'jwk' }),
                            { kid: 'job', use: 'sig', alg: 'ES256' });
  await kit.admin(BASE, '/applications/set', { application: agent.client,
    attribute: 'oauthJwks', value: JSON.stringify({ keys: [jwk] }) });
  const action = { actions: ['delete'], identifier: w.audience + 'exports',
    details: { reason: 'expired', megabytes: '500' } };
  const first = detailOf(action);
  const had = await approved(w, alice, agent, first, { standing: 'yes' });
  const sub = parts(had.token).claims.sub;
  const now = Math.floor(Date.now() / 1000);
  const said = { iss: agent.client, sub: sub, aud: issuer, iat: now,
                 exp: now + 120 };
  const go = function (claims, detail, key, client) {
    return ask(w, client || agent.client, signed(key || keys.privateKey,
      Object.assign({}, said, claims)), {
      subject_token_type: TYPE + 'self_signed',
      authorization_details: JSON.stringify([detail]) });
  };
  const second = detailOf(action);
  const run = claimsOf(await go({}, second));
  job.check('10. a run a standing approval covers is issued one with ' +
    'nobody present', function () {
    assert.strictEqual(run.sub, sub);
    assert.strictEqual(run.tctx.delegation, agent.delegation);
    assert.strictEqual(run.tctx.transaction.id, second.transaction_id);
    assert.strictEqual(run.tctx.transaction.operation, 'delete');
    assert.ok(run.tctx.standing_approval && run.tctx.approval);
    assert.ok(run.tctx.session && run.tctx.risk);
    assert.strictEqual(run.scope, READ);
  });
  const again = claimsOf(await go({}, second));
  const rows = await kit.call('GET', BASE + '/admin-api/agent-standing');
  const row = rows.json.standing.filter(function (one) {
    return one.id === run.tctx.standing_approval;
  })[0];
  job.check('10. asking again for the same run is not another run',
    function () {
      assert.strictEqual(again.tctx.approval, run.tctx.approval);
      assert.notStrictEqual(again.txn, run.txn);
      assert.strictEqual(row.runs, 2);
    });

  const other = 'agw-bob-' + w.stamp;
  await registry.ensurePerson(BASE, other, w.password);
  const bob = parts(await w.signIn({ username: other })).claims.sub;
  const none = [
    ['a person who gave no standing approval', { sub: bob }, action],
    ['another action', {}, Object.assign({}, action,
      { actions: ['archive'] })],
    ['another resource', {}, Object.assign({}, action,
      { identifier: w.audience + 'all' })],
    ['a detail the person did not approve', {}, Object.assign({}, action,
      { details: { reason: 'expired', megabytes: '501' } })]
  ];
  for (const one of none) {
    await refused('10. ' + one[0] + ' is not covered', 'STS-AGENT-0659',
      'invalid_request', function () {
        return go(one[1], detailOf(one[2]));
      });
  }
  const page = await alice.page('/portal/agent-approvals');
  job.check('10. and nobody was asked about any of them', function () {
    assert.deepStrictEqual(page.json.rows.filter(function (one) {
      return one.state === 'pending' && one.agentId === agent.urn;
    }), []);
  });
  const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const unverified = [
    ['signed by a key the client did not register', {},
     stranger.privateKey],
    ['of another issuer', { iss: 'somebody' }],
    ['for another audience', { aud: w.audience }],
    ['that has expired', { iat: now - 200, exp: now - 100 }],
    ['that lives an hour', { exp: now + 3600 }],
    ['that names the person another way', { sub: w.username }]
  ];
  for (const one of unverified) {
    await refused('10. a subject token ' + one[0] + ' is refused',
      'STS-AGENT-0658', 'invalid_request', function () {
        return go(one[1], detailOf(action), one[2]);
      });
  }
  await refused('10. a subject token that says where the work began is ' +
    'refused', 'STS-AGENT-0662', 'invalid_request', function () {
    return go({ sts_origin: { iss: 'https://elsewhere.example',
      sub: 'somebody' } }, detailOf(action));
  });
  const assess = (score) => kit.admin(BASE, '/agent-risk/assess',
    { agent: agent.id, score: score });
  await assess(10);
  const risky = await go({}, detailOf(action));
  await assess(1);
  job.check('10. at a HIGH risk it is refused', function () {
    assert.ok(risky.status >= HttpStatus.BAD_REQUEST &&
      !risky.json.access_token, risky.text.slice(0, 300));
  });
  await refused('10. and the standing approval has ended, so at a LOW risk ' +
    'it covers nothing', 'STS-AGENT-0659', 'invalid_request', function () {
    return go({}, detailOf(action));
  });
  await kit.admin(BASE, '/agent-standing/restore',
                  { id: run.tctx.standing_approval });
  await kit.admin(BASE, '/agent-standing/revoke',
                  { id: run.tctx.standing_approval });
  await refused('10. a revoked standing approval covers no run',
    'STS-AGENT-0659', 'invalid_request', function () {
      return go({}, detailOf(action));
    });
  const kept = await kit.call('GET', BASE + '/admin-api/agent-standing');
  job.check('10. and it is the person\'s to give again', function () {
    assert.ok(kept.json.standing.every(function (one) {
      return one.agentId !== agent.urn || one.state === 'revoked';
    }));
  });
  log.debug('Leaving scheduled().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'transaction tokens (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const meta = await kit.call('GET', BASE +
    '/.well-known/openid-configuration');
  issuer = meta.json.issuer;
  const w = await exchangeKit.world(BASE, [WRITE]);
  // Before any host exists.
  await shipsOff(w);

  const agent = await working(w, 'worker');
  const stranger = await working(w, 'stranger');
  // The tool's own client is the gateway in front of it.
  const gateway = w.tool;
  await kit.admin(BASE, '/applications/add', { application: gateway,
    attribute: 'oauthGrantType', value: EXCHANGE });
  await kit.host(BASE, w.dn, gateway);
  await whatItSays(w, agent);
  await whatTheCallerAdds(w, agent);
  await refusals(w, agent, stranger);
  await kit.host(BASE, w.dn, w.web);
  await mislabelled(w);
  await whoAsks(w, agent);
  await ended(w, gateway);
  const stale = await replacements(w, agent, gateway);
  await expiredSubject(w, agent);
  await doors(w, agent);
  await atTheTool(w, agent, stale);
  const alice = await portalSignin.signInToThePortal(BASE, w.username, null,
    { password: w.password });
  await approvals(w, alice, gateway);
  await scheduled(w, alice,
    crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }));
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
