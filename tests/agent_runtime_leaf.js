// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_runtime_leaf.js
//
// ===========================================================================
// A CALL DECIDES THE DELEGATION ITS TOKEN WAS ISSUED ON, AND ASKS OF THE ONES
// ABOVE IT ONLY WHETHER THEY ARE LIVE (#3689; rcbj, 2026-12-30: "Should I
// change the runtime check to decide only the most recent delegation and
// check the earlier ones for liveness only, counting lifecycle state,
// sponsor and standing as liveness?" — "yes").
//
// A child process runs the whole protocol stack on an http listener of its
// own, as `agent_lineage_holds.js` does, with the same lineage: Alice
// delegates to a worker agent, the worker's delegation has a child to a
// gateway that is an agent, and that one a child to a bridge. The gateway
// exchanges the worker's token and keeps what it is issued, on its own
// delegation. A call is the three runtime doors: introspection, the AuthZEN
// decision about the gateway, and the token standing check (`mayUse()`).
// The next exchange is the bridge's exchange of the gateway's kept token.
//
// 1. The worker's delegation narrowed after the gateway's token was issued:
//    the gateway's calls still pass, and introspection reports the scope and
//    the operations the token was issued with; the next exchange narrows.
// 2. The worker's own token is on the delegation that was narrowed, which is
//    its most recent hop, so its calls are decided on what is left.
// 3. The gateway's own delegation narrowed: its calls are refused for what
//    was taken away, and introspection reports what is left.
// 4. An operation class added to the worker's host after the gateway's
//    token was issued: the gateway's calls still pass; the next exchange
//    needs an approval for it.
// 5. Each kind of liveness of an earlier delegation refuses the gateway's
//    next call under its own reason: revoked, suspended, past its expiry,
//    the worker suspended (its lifecycle), the worker's sponsor disabled,
//    the person disabled, a hold at the worker's host, the worker marked as
//    compromised.
// ===========================================================================

// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read,list=read';

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'agent_runtime_leaf',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, as the program of `node -e`: exempt from the
// Entering/Leaving rule, as a child's program is.
function childMain() {
  const ROOT_DIR = process.env.ARL_ROOT;
  const OUT = process.env.ARL_OUT;
  const fs = require('fs');
  const http = require('http');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  let port = 0;
  function send(method, where, form) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form || {}).toString();
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: method,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                   Accept: 'application/json',
                   'Content-Length': Buffer.byteLength(body) } },
      function (res) {
        let text = '';
        res.on('data', function (d) {
          text += d;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json || {} });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const claimsOf = function (value) {
    return value ? JSON.parse(Buffer.from(value.split('.')[1],
      'base64url').toString()) : {};
  };
  const brief = function (r) {
    return r.status + ' ' + r.text.slice(0, 300);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const agents = require(ROOT_DIR + '/common/agents');
    const delegations = require(ROOT_DIR + '/common/agent_delegations');
    const hosts = require(ROOT_DIR + '/common/agent_hosts');
    const holds = require(ROOT_DIR + '/common/agent_holds');
    const decision = require(ROOT_DIR + '/authzen/agent_decision');
    const issuance = require(ROOT_DIR + '/common/agent_issuance');
    const question = require(ROOT_DIR + '/common/agent_question');
    const verdicts = require(ROOT_DIR + '/xacml/agent_verdicts');
    const credentials = require(ROOT_DIR + '/common/credentials');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    port = server.address().port;
    const stamp = Date.now().toString(36);
    const ALICE = 'arl-alice-' + stamp;
    const AUDIENCE = 'https://tools.example/arl-' + stamp;
    const READ = 'arl.read';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
    const ADMIN = { administrator: true, name: 'arl', realm: 'example' };
    // Who may set a host's operation classes (`agent_host_classes.js`).
    const SECURITY = { standing: ['administrator', 'security-administrator'],
      kind: 'person', name: 'arl-security', dn: 'uid=arl-sec,o=test',
      keys: ['uid=arl-sec,o=test'], door: 'admin-api' };
    const person = function (name, sn) {
      return ldap.createUser(name, { invent: false, attributes: {
        cn: name, givenName: 'A', sn: sn,
        mail: name + '@example.test' } }).dn;
    };
    const dn = person(ALICE, 'Leaf');

    const clientOf = function (name, more) {
      const id = 'arl-' + name + '-' + stamp;
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: [id],
          oauthClientSecret: 'secret-' + id,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://client.example/' + id],
          oauthAllowedScope: [READ],
          oauthGrantType: [EXCHANGE, 'authorization_code', 'refresh_token']
        }, more || {}) });
      note(made.ok === true, 'fixture: the client ' + name,
        JSON.stringify(made.errors));
      return id;
    };
    const tool = clientOf('tool', { oauthAudience: [AUDIENCE] });
    const plain = clientOf('web');
    const agentOf = function (name) {
      const client = clientOf(name);
      const id = agents.act('create', { owner: ALICE, sponsor: ALICE,
        purpose: name + ' ' + stamp }, 'arl').agent.id;
      const host = hosts.create(ADMIN, { displayName: 'host ' + name,
        owners: [dn], clientId: client });
      const ready = [agents.act('activate', { id: id }, 'arl'),
        agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: client }, 'arl'), host];
      note(ready.every(function (one) {
        return one.ok === true;
      }), 'fixture: the agent "' + name + '", its client and its host',
      JSON.stringify(ready).slice(0, 400));
      return { id: id, urn: 'urn:uuid:' + id, client: client,
               host: host.ok ? String(host.host.id) : '' };
    };
    const grant = function (from, to, extra) {
      const made = delegations.grant(Object.assign({ delegator: from,
        delegate: to.urn, sponsor: dn, scopes: [READ], heldScopes: [READ],
        audiences: [AUDIENCE], resources: [AUDIENCE],
        operations: ['read', 'list'],
        expiresAt: '2099-01-01T00:00:00Z' }, extra));
      note(made.ok === true, 'fixture: a delegation to ' + to.client,
        JSON.stringify(made));
      return made.ok ? String(made.relationship.id) : '';
    };
    const as = function (client, form) {
      return send('POST', '/oauth2/token', Object.assign({ client_id: client,
        client_secret: 'secret-' + client }, form));
    };
    const personToken = async function (who) {
      const redirectUri = 'https://client.example/' + plain;
      const granted = await chain.authorizationCode(
        'http://127.0.0.1:' + port, { clientId: plain,
          redirectUri: redirectUri, username: who || ALICE, password: 'x',
          scope: READ, extra: { resource: AUDIENCE } });
      const got = await as(plain, { grant_type: 'authorization_code',
        code: granted.code, code_verifier: granted.verifier,
        redirect_uri: redirectUri });
      note(!!got.json.access_token, 'fixture: the person\'s own token',
        brief(got));
      return got.json.access_token;
    };
    const exchange = function (client, subject) {
      return as(client, { grant_type: EXCHANGE, subject_token: subject,
        subject_token_type: ACCESS, requested_token_type: ACCESS,
        resource: AUDIENCE, scope: READ });
    };
    const taken = function (r, what) {
      note(r.status === HttpStatus.OK && !!r.json.access_token,
        'fixture: ' + what, brief(r));
      return r.json.access_token || '';
    };
    const introspect = async function (value) {
      const r = await send('POST', '/oauth2/introspect', { token: value,
        client_id: tool, client_secret: 'secret-' + tool });
      return r.status === HttpStatus.OK ? r.json : {};
    };
    // The lineage, each on a host of its own. `sponsor` sponsors the
    // worker's delegation.
    const lineage = async function (tag, sponsor) {
      const worker = agentOf(tag + '-worker');
      const gateway = agentOf(tag + '-gateway');
      const bridge = agentOf(tag + '-bridge');
      const top = grant(dn, worker, { depth: 3,
        delegates: [gateway.urn, bridge.urn], sponsor: sponsor || dn });
      const middle = grant(worker.urn, gateway, { parent: top, depth: 2,
        delegates: [bridge.urn] });
      grant(gateway.urn, bridge, { parent: middle, depth: 1 });
      const own = taken(await exchange(worker.client, await personToken()),
        tag + ': the worker\'s token');
      const kept = taken(await exchange(gateway.client, own),
        tag + ': the token the gateway keeps');
      const claims = claimsOf(kept);
      note(claims.relationshipId === middle &&
        (claims.act || {}).sub === gateway.urn &&
        Array.isArray(claims.operations) &&
        claims.operations.indexOf('read') >= 0,
      'fixture: ' + tag + ': the gateway\'s token is on its own delegation, ' +
        'for read', JSON.stringify(claims));
      return { worker: worker, gateway: gateway, bridge: bridge, top: top,
        middle: middle, own: own, kept: kept, claims: claims,
        ownClaims: claimsOf(own) };
    };
    // The AuthZEN decision about an agent, on its token's delegation and
    // session.
    const decide = function (agent, claims, operation) {
      const answer = decision.decide({
        subject: { type: 'agent', id: agent.urn },
        action: { name: operation || 'read' },
        resource: { type: 'api', id: AUDIENCE },
        agent: { session: claims.sessionId,
                 delegation: claims.relationshipId } }, null);
      return (answer && answer.verdict) || { permit: false, code: 'none' };
    };
    // The token standing check of one operation, with no session, so only
    // the delegations and the parties decide.
    const uses = function (world, operation) {
      const got = issuance.mayUse({ agentId: world.gateway.urn,
        relationshipId: world.middle, sessionId: '', door: 'use',
        grant: '' }, [{ scope: READ }, { target: AUDIENCE },
        { operation: operation || 'read' }]);
      return { ok: got.ok === true && !got.dropped.length,
        reason: got.refused ? String(got.refused.reason) : (got.dropped[0]
          ? String(got.dropped[0].reason) : ''),
        detail: JSON.stringify(got.refused || got.dropped) };
    };
    // The three runtime doors, for the gateway's kept token.
    const calls = async function (world, label) {
      const seen = await introspect(world.kept);
      note(seen.active === true && seen.scope === world.claims.scope,
        label + ': the gateway\'s token is active at introspection, with ' +
        'the scope it was issued with', JSON.stringify(seen));
      const said = decide(world.gateway, world.claims);
      note(said.permit === true, label + ': the AuthZEN decision about the ' +
        'gateway is a permit', JSON.stringify(said));
      const use = uses(world);
      note(use.ok, label + ': the token standing check passes', use.detail);
    };
    // The next exchange: the bridge's, of the gateway's kept token.
    const next = async function (world) {
      const r = await exchange(world.bridge.client, world.kept);
      return { r: r, ops: r.json.access_token
        ? [].concat(claimsOf(r.json.access_token).operations || []) : null };
    };

    // --- 1. The worker's delegation narrowed after the gateway's token.
    const one = await lineage('narrow');
    await calls(one, '1. before');
    const narrowed = delegations.narrow(one.top, { operations: ['list'] });
    note(narrowed && narrowed.ok === true, 'fixture: the worker\'s ' +
      'delegation keeps list alone', JSON.stringify(narrowed));
    await calls(one, '1. the worker\'s delegation narrowed');
    const n1 = await next(one);
    note(n1.r.status === HttpStatus.BAD_REQUEST ||
      (n1.ops && n1.ops.indexOf('read') < 0 && n1.ops.indexOf('list') >= 0),
    '1. the next exchange is decided on the narrowed chain: it carries no ' +
      'read', brief(n1.r) + ' ' + JSON.stringify(n1.ops));
    // The gateway's delegation now lists more than its parent passes on.
    const asIssued = delegations.liveById(one.middle);
    note(asIssued.ok === false &&
      errorCodes.codeOf(asIssued) === 'STS-AGENT-0073',
    '1. and the register every issuance asks refuses the gateway\'s ' +
      'delegation as wider than its parent', JSON.stringify(asIssued));

    // --- 2. The worker's own token: its delegation is its leaf.
    const workerSaid = decide(one.worker, one.ownClaims);
    note(workerSaid.permit === false, '2. the AuthZEN decision about the ' +
      'worker, on the delegation narrowed, refuses read',
    JSON.stringify(workerSaid));
    const listed = decide(one.worker, one.ownClaims, 'list');
    note(listed.permit === true, '2. and permits list, which it kept',
      JSON.stringify(listed));
    const ownSeen = await introspect(one.own);
    note(ownSeen.active === true && ownSeen.scope === one.ownClaims.scope,
      '2. the worker\'s token, which kept an operation, is active at ' +
      'introspection', JSON.stringify(ownSeen));

    // --- 3. The gateway's own delegation narrowed: the leaf is decided.
    const three = await lineage('leaf');
    await calls(three, '3. before');
    const leafNarrowed = delegations.narrow(three.middle,
      { operations: ['list'] });
    note(leafNarrowed && leafNarrowed.ok === true, 'fixture: the gateway\'s ' +
      'delegation keeps list alone', JSON.stringify(leafNarrowed));
    const said3 = decide(three.gateway, three.claims);
    note(said3.permit === false, '3. the AuthZEN decision about the gateway ' +
      'refuses read', JSON.stringify(said3));
    const use3 = uses(three);
    note(!use3.ok, '3. the token standing check refuses read', use3.detail);
    note(uses(three, 'list').ok, '3. and passes list',
      uses(three, 'list').detail);
    const seen3 = await introspect(three.kept);
    note(seen3.active === true && seen3.scope === three.claims.scope,
      '3. the gateway\'s token, which kept an operation, is active at ' +
      'introspection', JSON.stringify(seen3));
    const gone3 = delegations.narrow(three.middle,
      { scopes: [], operations: ['list'] });
    const seen3b = await introspect(three.kept);
    note(gone3 && gone3.ok === true && seen3b.active === false,
      '3. with its scope taken from the gateway\'s own delegation too, the ' +
      'token is not active at introspection',
    JSON.stringify([gone3, seen3b]));

    // --- 4. An operation class added to the worker's host afterwards.
    const four = await lineage('class');
    await calls(four, '4. before');
    const classed = hosts.update(SECURITY, four.worker.host,
      { operationClasses: ['read=consequential'] });
    note(classed && classed.ok === true, 'fixture: the worker\'s host ' +
      'classes read as consequential', JSON.stringify(classed));
    await calls(four, '4. a class added to the worker\'s host');
    const issued4 = verdicts.ask({ action: verdicts.ACTION.ISSUE,
      about: question.gather({ agentId: four.gateway.urn,
        relationshipId: four.middle, door: 'oauth',
        grant: 'token-exchange' }),
      questions: [{ operation: 'read', resource: AUDIENCE }] });
    note(issued4.ok === false && issued4.refused &&
      issued4.refused.reason === 'class-approval',
    '4. the issuance of the gateway\'s next hop needs an approval for read',
    JSON.stringify(issued4.refused));
    const n4 = await next(four);
    note(n4.r.status === HttpStatus.BAD_REQUEST ||
      (n4.ops && n4.ops.indexOf('read') < 0),
    '4. and the next exchange carries no read without one',
    brief(n4.r) + ' ' + JSON.stringify(n4.ops));

    // --- 5. Each kind of liveness of the worker's delegation, or of a
    // party on it, refuses the gateway's next call.
    const stops = async function (tag, act, reasons, sponsor) {
      const world = await lineage(tag, sponsor);
      const before = uses(world);
      note(before.ok, '5. ' + tag + ': before, the token standing check ' +
        'passes', before.detail);
      const done = await act(world);
      note(done !== false, 'fixture: 5. ' + tag + ' is done',
        JSON.stringify(done));
      const after = uses(world);
      note(!after.ok && reasons.indexOf(after.reason) >= 0, '5. ' + tag +
        ': the token standing check refuses, for ' + reasons.join(' or '),
      after.reason + ' ' + after.detail);
      const seen = await introspect(world.kept);
      note(seen.active === false, '5. ' + tag + ': and the gateway\'s token ' +
        'is not active at introspection', JSON.stringify(seen));
      const said = decide(world.gateway, world.claims);
      note(said.permit === false, '5. ' + tag + ': and the AuthZEN decision ' +
        'about the gateway refuses', JSON.stringify(said));
      return world;
    };
    await stops('revoked', function (w) {
      return delegations.revoke(w.top).ok;
    }, ['expired']);
    await stops('suspended', function (w) {
      return delegations.suspend(w.top).ok;
    }, ['not-live']);
    await stops('expiry', async function (w) {
      const soon = new Date(Date.now() + 1500).toISOString();
      const short = delegations.narrow(w.top, { expiresAt: soon });
      await new Promise(function (r) {
        setTimeout(r, 2000);
      });
      return short.ok;
    }, ['expired']);
    // Suspending an agent suspends the delegations that name it; resumed,
    // the worker's lifecycle is what is left to refuse.
    await stops('lifecycle', function (w) {
      const off = agents.act('suspend', { id: w.worker.id }, 'arl');
      const back = [w.top, w.middle].map(function (id) {
        return delegations.resume(id);
      });
      return off.ok === true && back.every(function (one) {
        return one && one.ok === true;
      });
    }, ['lifecycle']);
    const BOB = 'arl-bob-' + stamp;
    const bobDn = person(BOB, 'Sponsor');
    // Whatever a disabled account suspends is resumed, so that how the
    // party stands is what is left to refuse.
    const resumed = function (w) {
      return [w.top, w.middle].every(function (id) {
        const back = delegations.resume(id);
        return (back && back.ok === true) ||
          (delegations.read(id).relationship || {}).status === 'active';
      });
    };
    await stops('sponsor', function (w) {
      return credentials.setAccountDisabled(BOB, true) !== false &&
        resumed(w);
    }, ['sponsor'], bobDn);
    await stops('standing', function (w) {
      return credentials.setAccountDisabled(ALICE, true) !== false &&
        resumed(w);
    }, ['standing']);
    credentials.setAccountDisabled(ALICE, false);
    await stops('held-above', async function (w) {
      const placed = await holds.place({ userId: dn, hostId: w.worker.host,
        hosts: [{ id: w.worker.host }], reason: 'agent_runtime_leaf' },
      'arl-admin');
      return placed.ok;
    }, ['held-above']);
    await stops('compromised-above', function (w) {
      const reported = agents.compromised(w.worker.urn,
        { actor: 'arl-admin' });
      const back = agents.act('resume', { id: w.worker.id }, 'arl');
      [w.top, w.middle].forEach(function (id) {
        delegations.resume(id);
      });
      return reported.ok === true && back.ok === true;
    }, ['compromised-above']);

    ldap.close();
    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug('Entering run().');
  const out = path.join(os.tmpdir(), 'arl-' + process.pid + '-' +
    Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', ARL_ROOT: ROOT, ARL_OUT: out,
        LDAP_PORT: '0', LDAPS_PORT: '0',
        STS_AGENTS_OPERATION_CLASSES:
          process.env.STS_AGENTS_OPERATION_CLASSES }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 60,
    'the child process reported every finding',
    'exit ' + result.status + ' ' + (findings || []).length + ' ' +
      String(result.stderr || '').slice(-800)) || findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_runtime_leaf',
  describe: 'A call made with an agent\'s token decides the delegation it ' +
    'was issued on, and asks of the earlier ones only whether they are ' +
    'live: narrowing or classing an earlier one takes effect at the next ' +
    'exchange, ending, holding or disabling one refuses the next call ' +
    '(#3689)',
  run: require('./tools/operation_classes').during('read=read,list=read',
    run)
};
