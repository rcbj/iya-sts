// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gnap.js
//
// ===========================================================================
// AN AGENT'S GNAP DERIVATION (#3028, section 9), OVER HTTP.
//
// A person approves a web application's grant (RFC 9635) on the approval
// page. The API gateway of `gnap_chain_kit.js`'s cast is an agent here: its
// GNAP client is the agent's credential, and it derives a token from the one
// it was handed (RFC 9767 section 4). The same rules as `sts_agent_token.js`
// has for RFC 8693 apply:
//
// 1. No delegation from the person, no token.
// 2. With one, the derived token names the relationship.
// 3. A right the delegation does not cover is refused.
// 4. The token is rotated while the delegation lives and not once it is
//    revoked, and nothing more is derived.
// 5. A suspended credential starts no grant.
// 6. A delegation that requires an approval is refused where no
//    transaction is named.
// 7. A user assertion with no interaction (RFC 9635 section 2.4) is honoured
//    for the web application, and not once that is an agent's client. The
//    person is not asked on the page either, until they delegate, and what
//    they approved gets nothing once the delegation is gone.
// 8. Two live sessions break nothing. `agent_session` names one, and the
//    original token is then held to it, as a subject token is in RFC 8693.
//    Terminating it ends the derived token, and no other token starts
//    anything in it.
// 9. A hold on the person's agents at the host stops the derivation and the
//    rotation for that person, and neither for another person.
// 10. What the person approved for the agent's client before is remembered
//    while the delegation lives, and does not stand in for it afterwards.
// 11. A request that waits for the person on their portal, who is not there,
//    is not approved there without the delegation, and is with it.
// 12. The derivation opens a session of the host's: its client proved its
//    key. In either mode. A request with another key opens none.
//
// `local: true`. The chain's entries stay, as its own jobs leave theirs; the
// agent is terminated.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./gnap_chain_kit.js');
const flow = require('./gnap_flow.js');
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

const log = require('bunyan').createLogger({ name: 'sts_agent_gnap',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

// Its own entries on every run: an agent's client is held by one agent.
const TAG = 'gnagt' + kit.stamp();
const DELEGATES = { semantics: ['delegation'], default: 'delegation' };
const IMPERSONATES = { semantics: ['impersonation'],
  default: 'impersonation' };
const job = kit.counter(log);

function denied(r) {
  log.debug('Entering denied().');
  const error = r.json && r.json.error;
  log.debug('Leaving denied().');
  return r.status >= HttpStatus.BAD_REQUEST && !!error &&
    !(r.json || {}).access_token;
}

function deriving(G, cast, value, session) {
  log.debug('Entering deriving().');
  const tier = cast.gateway;
  log.debug('Leaving deriving().');
  return tier.client.send('POST', G.h.GRANT, { json: {
    client: { key: tier.client.keyObject() },
    existing_access_token: value,
    access_token: { access: chain.rightsFor(cast, tier.next) },
    agent_session: session } });
}

function introspectedAs(G, tier, value) {
  log.debug('Entering introspectedAs().');
  log.debug('Leaving introspectedAs().');
  return tier.client.send('POST', G.h.realmBase + '/gnap/introspect',
    { json: { access_token: value,
              resource_server: { key: tier.client.keyObject() } } });
}

function introspected(G, cast, value) {
  log.debug('Entering introspected().');
  log.debug('Leaving introspected().');
  return introspectedAs(G, cast.esb, value);
}

function rotate(tier, token) {
  log.debug('Entering rotate().');
  assert.ok(token.manage && token.manage.uri, 'the derived token has no ' +
    'management URI: ' + JSON.stringify(token).slice(0, 300));
  log.debug('Leaving rotate().');
  return tier.client.send('POST', token.manage.uri,
    { token: (token.manage.access_token || {}).value });
}

async function restricted(G, cast, agent, person, hostId) {
  log.debug('Entering restricted().');
  const tier = cast.gateway;
  // Another person, with the password the harness signs everybody in with.
  const second = Object.assign({}, cast, { user: 'other-' + TAG });
  await registry.ensurePerson(G.base, second.user, cast.password);
  const other = await kit.personDn(G.base, second.user);
  await kit.delegate(G.base, other, agent.urn, other, {
    scopes: [cast.esb.uri + 'read'], audiences: [cast.esb.uri] });
  const hers = (await chain.approvedGrant(G, cast)).value;
  const his = (await chain.approvedGrant(G, second)).value;
  const first = await chain.derive(G, cast, tier, hers);
  const twin = await chain.derive(G, second, tier, his);
  const hold = await kit.hold(G.base, person, hostId);
  const stopped = await deriving(G, cast, hers);
  const stuck = await rotate(tier, first);
  const served = await deriving(G, second, his);
  const turned = await rotate(tier, twin);
  job.check('9. a hold stops the agent for that person', function () {
    assert.ok(denied(stopped), stopped.text.slice(0, 400));
    assert.ok(denied(stuck), stuck.text.slice(0, 400));
  });
  job.check('9. and not for another person', function () {
    assert.ok(served.json.access_token, served.text.slice(0, 400));
    assert.ok(turned.json.access_token, turned.text.slice(0, 400));
  });
  await kit.admin(G.base, '/agent-holds/restore', { holdId: hold });
  log.debug('Leaving restricted().');
}

async function sessions(G, cast, agent, relationship) {
  log.debug('Entering sessions().');
  const one = await kit.openSession(G.base, agent.urn, relationship.id,
    cast.esb.uri);
  const two = await kit.openSession(G.base, agent.urn, relationship.id,
    cast.esb.uri);
  const held = (await chain.approvedGrant(G, cast)).value;
  const first = await deriving(G, cast, held, one.id);
  assert.ok(first.json.access_token, first.text.slice(0, 400));
  const seen = await introspected(G, cast, first.json.access_token.value);
  const other = await deriving(G, cast, held, two.id);
  const unknown = await deriving(G, cast, held, 'no-such-session');
  job.check('8. a derivation names its session, and only that one',
    function () {
      assert.strictEqual(seen.json.sessionId, one.id, seen.text);
      assert.ok(denied(other), other.text.slice(0, 400));
      assert.ok(denied(unknown), unknown.text.slice(0, 400));
    });
  const unused = (await chain.approvedGrant(G, cast)).value;
  const about = await kit.session(G.base, one.id);
  job.check('8. and the session correlates the token', function () {
    assert.ok(about.correlation.events.some(function (event) {
      return event.kind === 'issuance';
    }), JSON.stringify(about));
  });
  await kit.admin(G.base, '/agent-sessions/terminate', { id: one.id });
  const dead = await introspected(G, cast,
    first.json.access_token.value);
  const late = await deriving(G, cast, held);
  job.check('8. a terminated session ends the token and what follows it',
    function () {
      assert.strictEqual(dead.json.active, false, dead.text);
      assert.ok(denied(late), late.text.slice(0, 400));
    });
  // A token no session is bound to, so that only the session can refuse.
  await kit.refusedAs(G.base, 'STS-AGENT-0092', function () {
    return deriving(G, cast, unused, one.id);
  }, denied);
  job.check('8. an ended session is not named again', function () {});
  log.debug('Leaving sessions().');
}

// The host's own session, by the key its client signed with.
async function opens(G, cast, host) {
  log.debug('Entering opens().');
  const rows = await kit.hostSessions(G.base, host.id, function (seen) {
    return seen.length > 0;
  });
  const before = rows.length;
  // The gateway's key object, signed with another client's key.
  const forged = await cast.webapp.client.send('POST', G.h.GRANT, { json: {
    client: { key: cast.gateway.client.keyObject() },
    existing_access_token: 'none',
    access_token: { access: chain.rightsFor(cast, cast.esb) } } });
  const after = await kit.hostSessions(G.base, host.id);
  job.check('12. a derivation opens a session of its host\'s, and a ' +
    'request signed with another key does not', function () {
    assert.ok(before > 0, 'no session was opened');
    rows.forEach(function (row) {
      assert.strictEqual(row.how, 'gnap', JSON.stringify(row));
      assert.strictEqual(row.live, true, JSON.stringify(row));
    });
    assert.ok(denied(forged), forged.text.slice(0, 400));
    assert.strictEqual(after.length, before, JSON.stringify(after));
  });
  log.debug('Leaving opens().');
}

// The trusted client that needs no interaction for a verified person: the
// same request, before and after an agent holds that client.
async function assertion(G, cast) {
  log.debug('Entering assertion().');
  await chain.provisionCast(G, cast, { webapp1: IMPERSONATES,
    apigw1: DELEGATES }, { finish: G.h.FINISH, skipInteraction: true,
    oidcClient: true });
  const signed = await chain.oidcSignIn(G, cast);
  const present = function () {
    return chain.presentAssertion(G, cast.webapp, signed.value,
      cast.gateway, cast);
  };
  const plain = await present();
  job.check('7. a user assertion is honoured for an ordinary client',
    function () {
      assert.ok(plain.json && plain.json.access_token,
        plain.status + ' ' + plain.text.slice(0, 400));
    });
  const agent = await kit.agent(G.base, cast.user, cast.webapp.identifier,
    'gnap web ' + TAG);
  await kit.refusedAs(G.base, 'STS-AGENT-0355', present, denied);
  job.check('7. and not for an agent\'s', function () {});
  const ask = function (client) {
    return G.h.redirectGrant(client || cast.webapp.client, cast.user, {
      access_token: { access: chain.rightsFor(cast, cast.gateway) } });
  };
  const outcome = async function (client) {
    try {
      const got = await ask(client);
      return { status: HttpStatus.OK, json: got.released,
               text: JSON.stringify(got.released) };
    } catch (e) {
      log.debug('Caught in assertion(): ' + e.message);
      return { status: HttpStatus.FORBIDDEN, json: { error: e.message },
               text: e.message };
    }
  };
  const stopped = function (r) {
    return /request_denied/.test(r.text) && !r.json.access_token;
  };
  const person = await kit.personDn(G.base, cast.user);
  // The host names the party's application, which registers its
  // identifier as the client id the host is found by (#3521).
  await kit.hostApplication(G.base, cast.webapp.identifier);
  await kit.host(G.base, person, cast.webapp.identifier);
  // Asked on the page from here on.
  await kit.admin(G.base, '/applications/set', { application:
    cast.webapp.identifier, attribute: 'gnapSkipInteraction',
    value: 'FALSE' });
  await kit.refusedAs(G.base, 'STS-AGENT-0398', outcome, function (r) {
    return /page is drawn; got 400/.test(r.text) &&
      /delegate to that agent/.test(r.text);
  });
  job.check('7. the person is stopped before the approval page',
    function () {});
  const delegate = function () {
    return kit.delegate(G.base, person, agent.urn, person, {
      scopes: [cast.gateway.uri + 'read'],
      audiences: [cast.gateway.uri] });
  };
  const undo = function (row) {
    return kit.admin(G.base, '/agent-delegations/revoke', { id: row.id });
  };
  const passing = await delegate();
  const begun = await cast.webapp.client.send('POST', G.h.GRANT, {
    json: G.h.grantBody(cast.webapp.client, {
      // Always on the page: what they agreed to before does not cover it.
      subject: { sub_id_formats: ['opaque'] },
      access_token: { access: chain.rightsFor(cast, cast.gateway) } }) });
  const browser = G.h.browser();
  const page = await G.h.reachApproval(browser, begun.json.interact.redirect,
    cast.user);
  assert.strictEqual((page.view || {}).kind, 'approve',
    JSON.stringify(page.view));
  await undo(passing);
  await kit.refusedAs(G.base, 'STS-AGENT-0398', function () {
    return G.h.answer(browser, page, 'allow');
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.location;
  });
  job.check('7. nor is an answer taken once the delegation is gone',
    function () {});
  let held = await delegate();
  const given = await ask();
  job.check('7. with one, the approval is issued on it', function () {
    assert.ok((given.released || {}).access_token,
      JSON.stringify(given.released).slice(0, 400));
  });
  const about = await introspectedAs(G, cast.gateway,
    given.released.access_token.value);
  job.check('7. and the token names the agent and the delegation',
    function () {
      assert.strictEqual(about.json.relationshipId, held.id, about.text);
      assert.strictEqual(about.json.situation, 'agent-for-person');
      assert.strictEqual((about.json.act || {}).sub, agent.urn, about.text);
    });
  // The same request again, as far as the approval page's own answer.
  const again = async function () {
    const r = await cast.webapp.client.send('POST', G.h.GRANT, {
      json: G.h.grantBody(cast.webapp.client, {
        access_token: { access: chain.rightsFor(cast, cast.gateway) } }) });
    return (await G.h.reachApproval(G.h.browser(), r.json.interact.redirect,
      cast.user)).page;
  };
  const followed = await again();
  await undo(held);
  await kit.refusedAs(G.base, 'STS-AGENT-0398', again, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.location;
  });
  job.check('10. a remembered approval needs the delegation still',
    function () {
      assert.ok(followed.status === HttpStatus.SEE_OTHER &&
        /interact_ref=/.test(followed.location), 'the approval was not ' +
        'remembered: ' + followed.status + ' ' + followed.location);
    });
  held = await delegate();
  // Something happens between the approval and the continuation.
  const between = function (act) {
    const late = Object.create(cast.webapp.client);
    let done = false;
    late.send = async function (method, url, opts) {
      // Once: a continuation sent too early is sent again.
      if (opts && opts.token && !done) {
        done = true;
        await act();
      }
      return cast.webapp.client.send(method, url, opts);
    };
    return function () {
      return outcome(late);
    };
  };
  await kit.refusedAs(G.base, 'STS-AGENT-0105', between(function () {
    return undo(held);
  }), stopped);
  job.check('7. nor is an approval released once the delegation is gone',
    function () {});
  await delegate();
  await kit.refusedAs(G.base, 'STS-AGENT-0161', between(function () {
    return kit.admin(G.base, '/agents/suspendCredential', { id: agent.id,
      credential: agent.credential });
  }), stopped);
  job.check('7. nor is an approval released on a suspended credential',
    function () {});
  await kit.admin(G.base, '/agents/terminate', { id: agent.id });
  log.debug('Leaving assertion().');
}

// In a realm of its own: the setting is the realm's. Last, because a second
// harness takes over the keys the first one registers.
async function absentOwner(root) {
  log.debug('Entering absentOwner().');
  const id = TAG.replace(/[^a-z0-9]/g, '').slice(0, 30);
  await kit.admin(root, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'agent GNAP (#3028)',
    overrides: { 'mail.transport': 'off', 'gnap.ownerApproval': true } });
  const base = root + '/realm/' + id;
  const cast = chain.castFor('ro' + TAG);
  kit.addresses(cast);
  const h = flow.harness({ base: root, realm: id, password: cast.password,
    log: log });
  cast.tiers.forEach(function (tier) {
    h.noteJobKey({ fields: { gnapKey: JSON.stringify(
      tier.client.keyObject()) } });
  });
  await chain.provisionCast({ base: base, api: base + '/admin-api', h: h },
    cast, { webapp1: DELEGATES }, { finish: h.FINISH });
  await kit.permissions(base, cast, ['read']);
  const person = await kit.personDn(base, cast.user);
  const client = cast.webapp.client;
  const agent = await kit.agent(base, cast.user, cast.webapp.identifier,
    'gnap absent ' + TAG);
  await kit.hostApplication(base, cast.webapp.identifier);
  await kit.host(base, person, cast.webapp.identifier);
  // No way to reach the person through the client, so it waits for them.
  const asked = await client.send('POST', h.GRANT, { json: {
    client: { key: client.keyObject() },
    access_token: { access: chain.rightsFor(cast, cast.gateway) },
    user: { sub_ids: [{ format: 'email',
      email: cast.user + '@suite.example.test' }] } } });
  assert.ok(asked.json && asked.json.continue && !asked.json.access_token,
    asked.status + ' ' + asked.text.slice(0, 400));
  const portal = await portalSignin.signInToThePortal(base, cast.user, null,
    { password: cast.password });
  const page = await portal.page('/portal/ciba');
  const waiting = ((page.json && page.json.gnap) || [])[0];
  assert.ok(waiting, JSON.stringify(page.json).slice(0, 400));
  const approve = async function () {
    const r = await portal.act('/portal/ciba', { action: 'gnap-approve',
      id: waiting.id, shown: waiting.shown,
      right: waiting.rights.map(function (one) {
        return one.field;
      }) });
    return { status: r.status, json: r.json || {},
             text: JSON.stringify(r.json) };
  };
  await kit.refusedAs(base, 'STS-AGENT-0398', approve, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok !== true;
  });
  await kit.delegate(base, person, agent.urn, person, {
    scopes: [cast.gateway.uri + 'read'], audiences: [cast.gateway.uri] });
  const given = await approve();
  job.check('11. an absent owner\'s answer on the portal needs the ' +
    'delegation', function () {
    assert.ok(given.status === HttpStatus.OK && given.json.ok === true,
      given.status + ' ' + given.text.slice(0, 400));
  });
  await kit.admin(root, '/realms/remove', { id: id });
  log.debug('Leaving absentOwner().');
}

async function test() {
  log.debug('Entering test().');
  const started = await chain.start(TAG);
  const G = started.G;
  const cast = started.cast;
  const tier = cast.gateway;
  kit.addresses(cast);
  await chain.provisionCast(G, cast, { apigw1: DELEGATES },
    { finish: G.h.FINISH });
  await kit.permissions(G.base, cast, ['read', 'write']);
  const read = cast.esb.uri + 'read';
  await kit.classify(G.base);
  const person = await kit.personDn(G.base, cast.user);
  const agent = await kit.agent(G.base, cast.user, tier.identifier,
    'gnap ' + TAG);
  const held = (await chain.approvedGrant(G, cast)).value;

  await kit.refusedAs(G.base, 'STS-AGENT-0105', function () {
    return deriving(G, cast, held);
  }, denied);
  job.check('1. an agent with no delegation derives nothing',
    function () {});

  await kit.hostApplication(G.base, tier.identifier);
  const host = await kit.host(G.base, person, tier.identifier);
  const narrow = await kit.delegate(G.base, person, agent.urn, person, {
    scopes: [cast.esb.uri + 'write'],
    audiences: [cast.esb.uri] });
  const outside = await deriving(G, cast, held);
  job.check('3. a right outside the delegation is refused', function () {
    assert.ok(denied(outside), outside.text.slice(0, 400));
  });
  await kit.admin(G.base, '/agent-delegations/revoke', { id: narrow.id });

  const relationship = await kit.delegate(G.base, person, agent.urn,
    person, { scopes: [read],
      // Two, so that losing one leaves the delegation live.
      audiences: [cast.esb.uri, cast.gateway.uri] });
  const derived = await chain.derive(G, cast, tier, held);
  const seen = await introspected(G, cast, derived.value);
  log.info('introspected: ' + seen.status + ' ' + seen.text);
  job.check('2. the derived token names the relationship', function () {
    assert.strictEqual(seen.json.active, true, seen.text.slice(0, 400));
    assert.strictEqual(seen.json.relationshipId, relationship.id);
    assert.strictEqual(seen.json.situation, 'agent-for-person');
  });
  job.check('2. and its act names the agent, and the client before it',
    function () {
      const act = seen.json.act || {};
      assert.strictEqual(act.sub, agent.urn, seen.text);
      assert.strictEqual((act.act || {}).sub, 'urn:sts:client:' +
        cast.webapp.identifier, seen.text);
    });

  await opens(G, cast, host);
  await sessions(G, cast, agent, relationship);
  await restricted(G, cast, agent, person, host.id);

  const renewed = await rotate(tier, derived);
  job.check('4. the derived token is rotated while the delegation lives',
    function () {
      assert.ok(renewed.json && renewed.json.access_token,
        renewed.status + ' ' + renewed.text.slice(0, 400));
    });
  // The audience comes to need a role this person has not got.
  const gate = 'gnag-gate-' + TAG;
  await kit.admin(G.base, '/roles/create-role', { role: gate });
  await kit.admin(G.base, '/applications/create', { identifier: gate,
    kind: 'oauth2-client', name: gate, protocols: ['oauth2'],
    fields: { oauthClientId: [gate], oauthAudience: [cast.esb.uri],
      appRequiredRole: [gate] } });
  // For no API it may still use, the token has ended.
  await kit.refusedAs(G.base, 'STS-AGENT-0395', function () {
    return rotate(tier, renewed.json.access_token);
  }, denied);
  job.check('4. nor rotated once the person may not use its audience',
    function () {});
  const spent = await introspected(G, cast,
    renewed.json.access_token.value);
  job.check('4. nor active while they may not', function () {
    assert.strictEqual(spent.json.active, false, spent.text);
  });
  await kit.admin(G.base, '/applications/remove', { application: gate,
    attribute: 'appRequiredRole', value: gate });
  await kit.admin(G.base, '/agent-delegations/revoke',
    { id: relationship.id });
  const rotated = await rotate(tier, renewed.json.access_token);
  job.check('4. it is not rotated once the delegation is revoked',
    function () {
      assert.ok(denied(rotated), rotated.status + ' ' +
        rotated.text.slice(0, 400));
      assert.strictEqual(rotated.text.indexOf('STS-'), -1, rotated.text);
    });
  const more = await deriving(G, cast, held);
  job.check('4. and nothing more is derived', function () {
    assert.ok(denied(more), more.text.slice(0, 400));
  });

  const asking = await kit.delegate(G.base, person, agent.urn, person, {
    scopes: [read], audiences: [cast.esb.uri],
    approval: 'ciba' });
  // A token of its own: `held` stays in the session it was derived in.
  const fresh = (await chain.approvedGrant(G, cast)).value;
  await kit.refusedAs(G.base, 'STS-AGENT-0490', function () {
    return deriving(G, cast, fresh);
  }, denied);
  job.check('6. a derivation that names no transaction gets no approval',
    function () {});
  await kit.admin(G.base, '/agent-delegations/revoke', { id: asking.id });

  await assertion(G, cast);
  await kit.admin(G.base, '/agents/suspendCredential', { id: agent.id,
    credential: agent.credential });
  await kit.refusedAs(G.base, 'STS-AGENT-0161', function () {
    return tier.client.send('POST', G.h.GRANT, { json: {
      client: { key: tier.client.keyObject() },
      access_token: { access: chain.rightsFor(cast, tier.next) } } });
  }, denied);
  job.check('5. a suspended credential starts no grant', function () {});
  await kit.admin(G.base, '/agents/terminate', { id: agent.id });
  await absentOwner(G.base);
  assert.ok(job.checks >= 28, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
