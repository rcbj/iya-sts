// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_agent_signals.js
//
// ===========================================================================
// SHARED SIGNALS ABOUT AI AGENTS (#3028, section 16), OVER HTTP, WITH TWO
// REAL RECEIVERS: two applications of the realm, each with a poll stream of
// its own (RFC 8936). One is what the agent's delegation is for; the other
// has nothing to do with the agent.
//
//   1. every event type about an agent, caused through its own door — a
//      credential issued, suspended, activated, rotated and revoked; the
//      agent suspended, resumed and given another owner and sponsor; a
//      delegation granted, suspended, resumed and revoked; an execution
//      session ended; a hold placed and restored; a standing approval
//      revoked — reaches the concerned receiver as a signed SET about that
//      agent, and names nobody's reason or person that it should not;
//   2. the other receiver is sent none of it;
//   3. 150 events of one realm all arrive, each once;
//   4. a partner's `agent-runtime-compromised` suspends the agent, with an
//      audit row naming the partner, and is passed on; one signed by another
//      key, or for another audience, does nothing, and neither does one the
//      signal-response policy does not permit;
//   5. a realm whose streams take none of it refuses the agent's next
//      exchange, and calls its token inactive, all the same;
//   6. what one agent nobody assessed counts as is its level, and a change of
//      it is sent. A change of the realm's setting is not.
//
// The partner listens on every interface, and the service reaches it at
// OUTBOUND_TEST_HOST. `local: true`: the types are this service's own. The
// realms are removed.
// ===========================================================================

const assert = require("assert");
const http = require("http");
const https = require("https");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_agent_signals");
const facts = require("./service_facts.js");
const HttpStatus = require('../../common/http_status');
const exchange = require("./agent_exchange_kit.js");
const testCa = require("./outbound_test_ca.js");
const kit = require("./agent_job_kit.js");
const portalSignin = require("./portal_signin.js");
const ssfRoles = require("./ssf_roles.js");

const log = K.log;
const CAEP = "https://schemas.openid.net/secevent/caep/event-type/";
const OWN = "urn:iya:sts:secevent:event-type:";
const POLL = "urn:ietf:rfc:8936";
// More than the 128 the first cut could hold, and fewer than the 200
// (ssf.maxQueuedEvents) one stream keeps for a receiver that does not read.
const MANY = 150;
const POLICY = "signal-response";

const TX_KEY = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const ROGUE = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

// ------------------------------------------------------------- a receiver
async function receiver(realm, identifier, token) {
  log.debug("Entering receiver(). " + identifier);
  const base = K.rb(realm);
  for (const value of ["ssf.read", "ssf.manage"]) {
    await K.ok(base + "/admin-api/applications/add", {
      application: identifier, attribute: "oauthAllowedScope",
      value: value });
  }
  await ssfRoles.mapApplication(function (url, body) {
    return K.send(url, { json: body });
  }, base + "/admin-api", identifier, "ssf.read ssf.manage");
  const got = await token(identifier, { grant_type: "client_credentials",
                                        scope: "ssf.read ssf.manage" });
  assert.ok(got.json.access_token, got.text.slice(0, 300));
  const auth = { Authorization: "Bearer " + got.json.access_token };
  const made = await K.send(base + "/ssf/stream", { headers: auth,
    json: { delivery: { method: POLL }, events_requested: [
      CAEP + "credential-change", CAEP + "session-revoked",
      CAEP + "risk-level-change",
      OWN + "agent-status-changed", OWN + "agent-ownership-changed",
      OWN + "agent-delegation-changed", OWN + "agent-hold-changed",
      OWN + "agent-approval-revoked",
      OWN + "agent-runtime-compromised"] } });
  assert.strictEqual(made.status, HttpStatus.CREATED, K.shown(made));
  assert.strictEqual(made.json.events_delivered.length, 9, K.shown(made));
  const jwks = await K.send(base + "/oauth2/jwks");
  log.debug("Leaving receiver().");
  return { base: base, auth: auth, id: made.json.stream_id, aud: made.json.aud,
           keys: (jwks.json || {}).keys || [], got: [] };
}

// A SET's claims, once one of the realm's keys has verified it.
function verified(one, jwt) {
  log.debug("Entering verified().");
  const parts = jwt.split(".");
  const header = JSON.parse(Buffer.from(parts[0], "base64url"));
  const jwk = one.keys.filter(function (key) {
    return key.kid === header.kid;
  })[0];
  assert.ok(jwk, "no published key " + header.kid);
  const pss = /^PS/.test(header.alg);
  assert.ok(nodeCrypto.verify("sha" + (header.alg.slice(2) || "256"),
    Buffer.from(parts[0] + "." + parts[1]), Object.assign(
      { key: jwk, format: "jwk", dsaEncoding: "ieee-p1363" },
      pss ? { padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING } : {}),
    Buffer.from(parts[2], "base64url")), "the SET does not verify");
  log.debug("Leaving verified().");
  return JSON.parse(Buffer.from(parts[1], "base64url"));
}

// Everything waiting for a receiver, verified and acknowledged. `got` keeps
// those about an agent or a hold, in the order they came: the realm's streams
// carry its applications' own events as well.
async function read(one) {
  log.debug("Entering read().");
  const now = [];
  for (let more = true; more;) {
    const r = await K.send(one.base + "/ssf/poll", { headers: one.auth,
      json: { stream_id: one.id, returnImmediately: true, maxEvents: 100 } });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    const sets = r.json.sets || {};
    const jtis = Object.keys(sets);
    jtis.forEach(function (jti) {
      const claims = verified(one, sets[jti]);
      const uri = Object.keys(claims.events)[0];
      if (!claims.sub_id || !(claims.sub_id.agent ||
                              claims.sub_id.agent_host)) {
        return;
      }
      now.push({ jti: claims.jti, type: uri.replace(CAEP, "").replace(OWN, ""),
                 body: claims.events[uri], subject: claims.sub_id,
                 text: JSON.stringify(claims) });
    });
    if (jtis.length) {
      await K.send(one.base + "/ssf/poll", { headers: one.auth,
        json: { stream_id: one.id, ack: jtis, returnImmediately: true,
                maxEvents: 0 } });
    }
    more = jtis.length > 0;
  }
  one.got = one.got.concat(now);
  log.debug("Leaving read(). " + now.length);
  return now;
}

// Reads until `enough(events)` holds or five seconds passed.
async function until(one, enough) {
  log.debug("Entering until().");
  let all = await read(one);
  for (let i = 0; i < 20 && !enough(all); i += 1) {
    await K.sleep(250);
    all = all.concat(await read(one));
  }
  log.debug("Leaving until(). " + all.length);
  return all;
}

// Reads until half a second brings nothing, so what comes next is new.
async function quiet(one) {
  log.debug("Entering quiet().");
  do {
    await K.sleep(500);
  } while ((await read(one)).length);
  log.debug("Leaving quiet().");
}

// ---------------------------------------------------------------- the world
async function setUp(prefix, overrides) {
  log.debug("Entering setUp(). " + prefix);
  // The mode of the service: that kit makes a development realm unasked.
  const product = await facts.isProduct(K.base + "/admin-api");
  const realm = await K.realm(prefix, product ? "product" : "development",
                              overrides);
  const world = await exchange.world(K.rb(realm));
  world.realm = realm;
  world.tool = "agw-tool-" + world.stamp;
  log.debug("Leaving setUp().");
  return world;
}

function act(world, path, body) {
  log.debug("Entering act(). " + path);
  log.debug("Leaving act().");
  return kit.admin(world.base, path, body);
}

async function agentNow(world, agent) {
  log.debug("Entering agentNow().");
  const r = await kit.call("GET", world.base + "/admin-api/agents?agent=" +
                           agent.id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving agentNow().");
  return r.json.agent;
}

// An agent with a standing approval: the person let one transaction of its
// repeat, in the portal.
async function repeats(world) {
  log.debug("Entering repeats().");
  const agent = await world.agent("repeats", true);
  await kit.delegate(world.base, world.dn, agent.urn, world.dn, {
    scopes: [world.scope], heldScopes: [world.scope],
    audiences: [world.audience], approval: "ciba", operations: ["delete"] });
  await act(world, "/xacml/create-from-template", {
    template: "agent-approval", name: "repeat", p_personChooses: "yes",
    p_administratorChooses: "yes", p_maxDays: "30", p_maxRuns: "10" });
  await act(world, "/agents/setApprovalPolicy", { id: agent.id,
                                                  policy: "repeat" });
  const asked = await world.exchange(agent.client, await world.signIn(), {
    authorization_details: JSON.stringify([{ type: "agent_transaction",
      transaction_id: "run-1", actions: ["delete"],
      identifier: world.audience + "exports",
      details: { reason: "expired" } }]) });
  assert.strictEqual(asked.json.error, "authorization_pending", asked.text);
  const portal = await portalSignin.signInToThePortal(world.base,
    world.username, null, { password: world.password });
  const task = (await portal.page("/portal/agent-approvals")).json.rows
    .filter(function (row) {
      return row.agentId === agent.urn || row.transactionId === "run-1";
    })[0];
  assert.ok(task, "the request is not in the portal");
  const said = await portal.api("POST", "/account-api/agent-approvals",
    { action: "approve", id: task.id, standing: "yes" });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const kept = await kit.call("GET", world.base +
                              "/admin-api/agent-standing");
  const row = kept.json.standing.filter(function (one) {
    return one.agentId === agent.urn;
  })[0];
  assert.ok(row, kept.text.slice(0, 300));
  log.debug("Leaving repeats().");
  return { agent: agent, standing: row.id };
}

// A certificate reference no agent holds yet.
function fingerprint() {
  log.debug("Entering fingerprint().");
  log.debug("Leaving fingerprint().");
  return "certificate-sha256:" + nodeCrypto.randomBytes(32).toString("hex");
}

// The agent and its live credential with that reference, as an act names them.
function held(answer, ref) {
  log.debug("Entering held().");
  const found = answer.agent.credentials.filter(function (cred) {
    return cred.ref === ref && cred.status !== "revoked";
  })[0];
  assert.ok(found, "no live credential " + ref);
  log.debug("Leaving held().");
  return { id: answer.agent.id, credential: found.id };
}

// ------------------------------------------- 1, 2: each type from its door
async function everyType(world, concerned, stranger) {
  log.debug("Entering everyType().");
  log.info("=== 1. every type, from its own door ===");
  const agent = await world.agent("all");
  const host = await kit.host(world.base, world.dn,
                              await world.client("elsewhere"));
  const other = "ags-bob-" + world.stamp;
  await act(world, "/users/create", { username: other, invent: false,
    attributes: { cn: other, sn: other, givenName: other,
                  mail: other + "@example.net" } });
  await quiet(concerned);
  const saw = [];
  // Does one act and says what the receiver was sent for it, about whom.
  const caused = async function (path, body, wanted, subject) {
    log.debug("Entering caused(). " + path);
    const answer = await act(world, path, body);
    const all = await until(concerned, function (events) {
      return events.length >= wanted.length;
    });
    const told = all.map(function (one) {
      return [one.type, one.body.change || one.body.change_type ||
        one.body.current_status || one.body.role || ""].join(" ").trim();
    });
    K.check("1. " + path + " sends " + wanted.join(", "), function () {
      assert.deepStrictEqual(told.slice().sort(), wanted.slice().sort());
      all.forEach(function (one) {
        assert.deepStrictEqual(Object.assign({}, one.subject,
          { session: undefined }), Object.assign({ session: undefined },
          subject || { format: "complex",
                       agent: { format: "uri", uri: agent.urn } }), one.text);
        assert.ok(one.text.indexOf("STS-") < 0 &&
          one.text.indexOf("quarterly") < 0 &&
          one.text.indexOf(other) < 0, one.text);
      });
    });
    all.forEach(function (one) {
      saw.push(one);
    });
    log.debug("Leaving caused().");
    return answer;
  };
  const id = { id: agent.id };
  let ref = fingerprint();
  let cred = held(await caused("/agents/issueCredential", Object.assign({
    kind: "certificate", ref: ref }, id), ["credential-change create"]), ref);
  await caused("/agents/suspendCredential", cred,
               ["credential-change update"]);
  await caused("/agents/activateCredential", cred,
               ["credential-change update"]);
  ref = fingerprint();
  cred = held(await caused("/agents/rotateCredential", Object.assign({}, cred,
    { ref: ref }), ["credential-change update"]), ref);
  await caused("/agents/revokeCredential", cred,
               ["credential-change revoke"]);
  await caused("/agents/update", Object.assign({ owner: other,
    sponsor: other }, id), ["agent-ownership-changed owner",
                            "agent-ownership-changed sponsor"]);
  const granted = await caused("/agent-delegations/grant", {
    // Another person's: one delegation is live in one direction.
    delegator: await kit.personDn(world.base, other), delegate: agent.urn,
    sponsor: world.dn,
    expiresAt: "2099-01-01T00:00:00Z", operations: ["read"],
    scopes: [world.scope],
    heldScopes: [world.scope], audiences: [world.audience],
    resources: [world.audience] }, ["agent-delegation-changed granted"]);
  const row = { id: granted.relationship.id };
  await caused("/agent-delegations/suspend", row,
               ["agent-delegation-changed suspended"]);
  await caused("/agent-delegations/resume", row,
               ["agent-delegation-changed resumed"]);
  const session = await kit.openSession(world.base, agent.urn, row.id,
                                        world.audience);
  await caused("/agent-sessions/terminate", { id: session.id },
               ["session-revoked"]);
  K.check("1. an ended session is named beside its agent", function () {
    assert.deepStrictEqual(saw.slice(-1)[0].subject.session,
                           { format: "opaque", id: session.id });
  });
  await caused("/agent-delegations/revoke", row,
               ["agent-delegation-changed revoked"]);
  K.check("1. a delegation's events name it", function () {
    assert.strictEqual(saw.slice(-1)[0].body.delegation_id, row.id);
  });
  const asking = await repeats(world);
  await quiet(concerned);
  await caused("/agent-standing/revoke", { id: asking.standing },
               ["agent-approval-revoked"],
               { format: "complex", agent: { format: "uri",
                                             uri: asking.agent.urn } });
  K.check("1. an approval's event names it", function () {
    assert.strictEqual(saw.slice(-1)[0].body.approval_id, asking.standing);
  });
  await caused("/agents/suspend", Object.assign(
    { reason: "quarterly review" }, id),
  ["agent-delegation-changed suspended", "agent-status-changed suspended"]);
  await caused("/agents/resume", id, ["agent-status-changed active"]);
  // Section 23's state is told by its own name.
  await caused("/agents/quarantine", Object.assign(
    { reason: "an unexplained export" }, id),
  ["agent-status-changed quarantined"]);
  await caused("/agents/releaseQuarantine", id,
               ["agent-status-changed suspended"]);
  await caused("/agents/resume", id, ["agent-status-changed active"]);
  const sub = (await world.signIn()).split(".")[1];
  const about = { format: "complex", user: { format: "iss_sub",
    iss: JSON.parse(Buffer.from(sub, "base64url")).iss,
    sub: JSON.parse(Buffer.from(sub, "base64url")).sub },
    agent_host: { format: "opaque", id: host.id } };
  await quiet(concerned);
  const placed = await caused("/agent-holds/place", { userId: world.username,
    hostId: host.id }, ["agent-hold-changed placed"], about);
  await caused("/agent-holds/restore", { holdId: placed.hold.id },
               ["agent-hold-changed restored"], about);
  await caused("/agents/revoke", id, ["agent-delegation-changed revoked",
                                      "agent-status-changed revoked"]);
  const heard = await read(stranger);
  K.check("2. an application the agent has nothing to do with hears none " +
          "of it", function () {
    assert.deepStrictEqual(heard, []);
  });
  log.debug("Leaving everyType().");
}

// ------------------------------------------------- 3: more than 128 of them
async function many(world, concerned) {
  log.debug("Entering many().");
  log.info("=== 3. " + MANY + " events ===");
  const agent = await world.agent("many");
  const ref = fingerprint();
  const body = held(await act(world, "/agents/issueCredential", {
    id: agent.id, kind: "certificate", ref: ref }), ref);
  await quiet(concerned);
  for (let i = 0; i < MANY; i += 1) {
    await act(world, i % 2 ? "/agents/activateCredential"
                           : "/agents/suspendCredential", body);
  }
  const all = await until(concerned, function (events) {
    return events.length >= MANY;
  });
  K.check("3. " + MANY + " events nobody read meanwhile all arrive, each " +
          "once", function () {
    assert.strictEqual(all.length, MANY);
    assert.strictEqual(new Set(all.map(function (one) {
      return one.jti;
    })).size, MANY);
    assert.ok(all.every(function (one) {
      return one.type === "credential-change" &&
             one.subject.agent.uri === agent.urn;
    }));
  });
  log.debug("Leaving many().");
}

// ------------------------------------------------------ 4: a partner's word
// The partner's transmitter: discovery, keys, a token, one poll stream. With
// `tls` it is asked over https.
function partnerAt(tx, tls) {
  log.debug("Entering partnerAt().");
  log.debug("Leaving partnerAt().");
  const answered = function (req, res) {
    const path = new URL(req.url, "http://x").pathname;
    const answers = {
      "/jwks": { keys: [Object.assign(TX_KEY.publicKey.export(
        { format: "jwk" }), { kid: "tx-1", alg: "ES256", use: "sig" })] },
      "/token": { access_token: "tx-token", token_type: "Bearer",
                  expires_in: 300 },
      "/stream": { stream_id: "s-1", iss: tx.iss, aud: "realm-receiver",
        delivery: { method: POLL, endpoint_url: tx.root + "/poll" } }
    };
    const body = path.indexOf("/.well-known/ssf-configuration") === 0
      ? { issuer: tx.iss, jwks_uri: tx.root + "/jwks",
          configuration_endpoint: tx.root + "/stream",
          status_endpoint: tx.root + "/status",
          verification_endpoint: tx.root + "/verify",
          delivery_methods_supported: [POLL] }
      : path === "/poll" ? tx.polls.shift() || { sets: {},
                                                 moreAvailable: false }
        : answers[path] || {};
    req.resume();
    req.on("end", function () {
      res.writeHead(path === "/stream" ? HttpStatus.CREATED : HttpStatus.OK,
                    { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    });
  };
  return tls ? https.createServer(tls, answered) : http.createServer(answered);
}

// What the partner needs to be dialled in product: https, a certificate the
// realm is told to trust, and its host on the realm's list. Null in
// development, where it is asked in the clear.
async function trusted(world) {
  log.debug("Entering trusted().");
  if (!await facts.isProduct(world.base + "/admin-api")) {
    log.debug("Leaving trusted(). Development.");
    return null;
  }
  const ca = await testCa.makeCa();
  const file = testCa.publishCa(ca);
  assert.ok(file, testCa.skipReason());
  await K.set(world.realm, "federation.outboundCaFile", file);
  await K.set(world.realm, "security.outboundAllowedHosts",
              K.HOST + ",private,loopback");
  log.debug("Leaving trusted().");
  return testCa.listenerCertificate(ca, K.HOST);
}

// A partner's level of risk: one more assessment, which never lowers.
async function partnerRisk(world, tx, concerned) {
  log.debug("Entering partnerRisk().");
  const agent = await world.agent("risky");
  await quiet(concerned);
  const says = async function (level, key) {
    log.debug("Entering says(). " + level);
    await partnerSays(world, tx, agent, { events: {
      "https://schemas.openid.net/secevent/caep/event-type/risk-level-change":
        { principal: "AGENT", current_level: level, previous_level: "LOW" }
    } }, key);
    const shown = await kit.call("GET", world.base +
      "/admin-api/agent-risk?agent=" + agent.id);
    log.debug("Leaving says().");
    return shown.json.risk.level;
  };
  const rogue = await says("HIGH", ROGUE);
  const high = await says("HIGH");
  const refused = await world.exchange(agent.client, await world.signIn());
  const low = await says("LOW");
  const of = (events) => events.filter((one) =>
    one.type === "risk-level-change" &&
    one.subject.agent.uri === agent.urn);
  const told = of(await until(concerned, (all) => of(all).length > 0))
    .concat(of(await until(concerned, (all) => of(all).length > 0)));
  K.check("4. a partner's risk-level-change raises an agent's level, a " +
          "forged one does not, and its LOW does not lower it", function () {
    assert.deepStrictEqual([rogue, high, low], ["LOW", "HIGH", "HIGH"]);
  });
  K.check("4. the change of the level is sent, once", function () {
    assert.deepStrictEqual(told.map((one) => one.body.current_level),
                           ["HIGH"], JSON.stringify(told).slice(0, 600));
  });
  K.check("4. and the agent it says is HIGH is refused", function () {
    assert.ok(!exchange.issued(refused), refused.text.slice(0, 300));
  });
  log.debug("Leaving partnerRisk().");
}

// What an agent nobody assessed counts as is its level, so changing it for
// one agent is told. Changing it for the realm is not.
async function restated(world, concerned, stranger) {
  log.debug("Entering restated().");
  log.info("=== 6. what an agent counts as ===");
  const agent = await world.agent("unscored");
  await quiet(concerned);
  await quiet(stranger);
  const says = (risk) => act(world, "/agents/setUnassessedRisk",
                             { id: agent.id, risk: risk });
  // LOW already; HIGH; refused outright, for which CAEP has no other word;
  // then back.
  for (const risk of ["LOW", "HIGH", "refuse", "default"]) {
    await says(risk);
  }
  const of = (events) => events.filter((one) =>
    one.type === "risk-level-change").map((one) =>
    [one.subject.agent.uri === agent.urn, one.body.principal,
     one.body.previous_level, one.body.current_level].join(" "));
  const told = of(await until(concerned, (all) => of(all).length >= 2));
  const setting = { key: "agents.unassessedRisk" };
  await act(world, "/config/set", Object.assign({ value: "HIGH" }, setting));
  const now = await kit.call("GET", world.base +
    "/admin-api/agent-risk?agent=" + agent.id);
  await act(world, "/config/reset", setting);
  await K.sleep(1000);
  const realm = of(await read(concerned));
  const elsewhere = of(await read(stranger));
  K.check("6. each change of one agent's level by its own setting is sent, " +
          "and a word that changes no level is not", function () {
    assert.deepStrictEqual(told, ["true AGENT LOW HIGH",
                                  "true AGENT HIGH LOW"]);
    assert.deepStrictEqual(elsewhere, []);
  });
  K.check("6. the realm's own setting changes the level and sends nothing",
          function () {
    assert.strictEqual(now.json.risk.level, "HIGH", now.text.slice(0, 300));
    assert.deepStrictEqual(realm, []);
  });
  log.debug("Leaving restated().");
}

async function partnerSays(world, tx, agent, over, key) {
  log.debug("Entering partnerSays().");
  const claims = Object.assign({ iss: tx.iss, aud: "realm-receiver",
    jti: nodeCrypto.randomBytes(8).toString("hex"),
    iat: Math.floor(Date.now() / 1000),
    sub_id: { format: "complex", agent: { format: "uri", uri: agent.urn } },
    events: { [OWN + "agent-runtime-compromised"]: {} } }, over || {});
  const encoded = [{ alg: "ES256", kid: "tx-1", typ: "secevent+jwt" }, claims]
    .map(function (part) {
      return Buffer.from(JSON.stringify(part)).toString("base64url");
    }).join(".");
  const signature = nodeCrypto.sign("sha256", Buffer.from(encoded),
    { key: (key || TX_KEY).privateKey, dsaEncoding: "ieee-p1363" });
  tx.polls.push({ sets: { [claims.jti]: encoded + "." +
    signature.toString("base64url") }, moreAvailable: false });
  await act(world, "/federation/signals-poll-now", { id: "partner" });
  log.debug("Leaving partnerSays().");
  return (await agentNow(world, agent)).lifecycle;
}

async function compromise(world, concerned) {
  log.debug("Entering compromise().");
  log.info("=== 4. a partner reports an agent compromised ===");
  const tx = { polls: [], root: "", iss: "" };
  const tls = await trusted(world);
  const server = partnerAt(tx, tls);
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  tx.root = (tls ? "https://" : "http://") + K.HOST + ":" + server.address().port;
  tx.iss = tx.root + "/partner";
  try {
    const agent = await world.agent("hit");
    const before = await world.exchange(agent.client, await world.signIn());
    await act(world, "/federation/create", { id: "partner",
      role: "service-provider", protocol: "ssf", peer: tx.iss });
    const fields = { fedSignalsEnabled: "TRUE",
      fedSignalsTokenUrl: tx.root + "/token",
      fedSignalsClientId: "realm-receiver",
      fedSignalsClientSecret: "tx-secret-" + K.STAMP };
    for (const field of Object.keys(fields)) {
      await act(world, "/federation/set", { id: "partner", field: field,
                                            value: fields[field] });
    }
    await act(world, "/federation/enable", { id: "partner" });
    await act(world, "/federation/signals-discover", { id: "partner" });
    await act(world, "/federation/signals-create-stream", { id: "partner" });
    const rogue = await partnerSays(world, tx, agent, {}, ROGUE);
    const elsewhere = await partnerSays(world, tx, agent,
                                        { aud: "somebody-else" });
    // The realm's own policy, without the rule.
    await act(world, "/xacml/create-from-template", { template: POLICY,
      name: POLICY, p_agentCompromiseEvents: "none-of-these" });
    const unpermitted = await partnerSays(world, tx, agent);
    await act(world, "/xacml/delete", { name: POLICY });
    K.check("4. a SET another key signed, one for another audience, and " +
            "one the policy does not permit suspend nothing", function () {
      assert.ok(exchange.issued(before), before.text.slice(0, 300));
      assert.deepStrictEqual([rogue, elsewhere, unpermitted],
                             ["active", "active", "active"]);
    });
    await quiet(concerned);
    const after = await partnerSays(world, tx, agent);
    const again = await partnerSays(world, tx, agent);
    const told = await until(concerned, function (all) {
      return all.length >= 4;
    });
    const next = await world.exchange(agent.client, await world.signIn());
    const itsOwn = function (all) {
      return all.filter(function (one) {
        return one.actor === "federation:partner";
      });
    };
    const rows = await kit.auditRows(world.base,
      "per=200&action=agent.lifecycle&q=" + agent.id, function (all) {
        return itsOwn(all).length > 0;
      });
    K.check("4. the partner's own suspends the agent, and its next " +
            "exchange is refused", function () {
      assert.deepStrictEqual([after, again], ["suspended", "suspended"]);
      assert.ok(!exchange.issued(next), next.text.slice(0, 300));
    });
    K.check("4. the audit row names the partner, once", function () {
      assert.strictEqual(itsOwn(rows.rows).length, 1,
                         rows.text.slice(0, 600));
    });
    K.check("4. and the compromise is passed on, once, with what it " +
            "ended", function () {
      assert.deepStrictEqual(told.map(function (one) {
        return one.type;
      }).sort(), ["agent-delegation-changed", "agent-runtime-compromised",
                  "agent-status-changed", "session-revoked"]);
    });
    await partnerRisk(world, tx, concerned);
  } finally {
    server.close();
  }
  log.debug("Leaving compromise().");
}

// ------------------------------------------- 5: nobody is told, all the same
async function unheard() {
  log.debug("Entering unheard().");
  log.info("=== 5. no stream takes any of it ===");
  const world = await setUp("agsnone", { "ssf.enabled": "false" });
  const agent = await world.agent("mute");
  const first = await world.exchange(agent.client, await world.signIn());
  assert.ok(exchange.issued(first), first.text.slice(0, 300));
  const live = await world.introspect(first.json.access_token);
  await act(world, "/agents/suspend", { id: agent.id });
  const dead = await world.introspect(first.json.access_token);
  const next = await world.exchange(agent.client, await world.signIn());
  K.check("5. with Shared Signals off, a suspended agent's token is " +
          "inactive and its next exchange refused", function () {
    assert.strictEqual(live.active, true, JSON.stringify(live));
    assert.strictEqual(dead.active, false, JSON.stringify(dead));
    assert.ok(!exchange.issued(next), next.text.slice(0, 300));
  });
  log.debug("Leaving unheard().");
}

async function test() {
  log.debug("Entering test().");
  const world = await setUp("agsig", {
    "federation.outboundAllowHttp": "true",
    "ssf.actOnSignalsInDevelopment": "true" });
  const concerned = await receiver(world.realm, world.tool, world.token);
  const stranger = await receiver(world.realm, await world.client("stranger"),
                                  world.token);
  await everyType(world, concerned, stranger);
  await many(world, concerned);
  await compromise(world, concerned);
  await restated(world, concerned, stranger);
  await unheard();
  log.debug("Leaving test().");
}

K.main(test, 29);
