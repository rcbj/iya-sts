// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_partner_stream.js
//
// ===========================================================================
// THIS REALM'S STREAM AT A FEDERATION PARTNER, AS AN ADMINISTRATOR MANAGES IT
// (SSF 1.0 section 8.1; #373, #1590; #444, phase 4).
//
// `sts_ssf_transmitters.js` is about what a partner's signal DOES here. This
// is about the acts of `POST /admin-api/federation/signals-*` themselves, at
// a stand-in transmitter in THIS process, and what it is asked:
//
//   A. the stream made: refused until the relationship can reach it, its
//      configuration discovered on the way, one stream and not two;
//   B. it read, changed, its status and its subjects, and its verification;
//      what the partner refuses is refused here and changes nothing;
//   C. a partner that takes its time holds up no other administrator, and an
//      act whose relationship is deleted meanwhile keeps nothing;
//   D. a stream whose creation was never answered is found at the partner by
//      its description, and deleted there;
//   E. a push stream: its header is the partner's alone, a replacement makes
//      a new one, and the one before is refused from then on;
//   F. the report of every partner's signals, paged, and a block lifted by
//      hand;
//   G. the stream deleted, and deleted with its relationship.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const http = require("http");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_partner_stream");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const POLL = "urn:ietf:rfc:8936";
const PUSH = "urn:ietf:rfc:8935";
const REVOKED = "https://schemas.openid.net/secevent/caep/event-type/" +
  "session-revoked";
const DISABLED = "https://schemas.openid.net/secevent/risc/event-type/" +
  "account-disabled";
const VERIFICATION =
  "https://schemas.openid.net/secevent/ssf/event-type/verification";
const TX_KEY = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const TX_JWK = Object.assign(TX_KEY.publicKey.export({ format: "jwk" }),
                             { kid: "tx-1", alg: "ES256", use: "sig" });
const SECRET = "tx-secret-" + K.STAMP;
let SP = null;
let ROOT = "";
let ISS = "";
// The transmitter's own: its streams by id, what it was asked, and how it is
// to misbehave — `hold(request)` answers a promise it waits for, `refuse` a
// status, `drop` closes the connection once the request has been acted on.
const tx = { streams: {}, made: 0, requests: [], polls: [],
             hold: null, refuse: 0, drop: false };

function shown(stream) {
  log.debug("Entering shown().");
  const out = Object.assign({}, stream);
  delete out.status;
  log.debug("Leaving shown().");
  return out;
}

// What the stream endpoint does. A hot path: every request is in
// `tx.requests`.
function streamCall(req, url, body) {
  const id = url.searchParams.get("stream_id") || body.stream_id || "";
  const held = tx.streams[id];
  if (req.method === "POST") {
    tx.made += 1;
    const made = "s-" + tx.made;
    tx.streams[made] = { stream_id: made, aud: "realm-receiver",
      events_supported: [REVOKED, DISABLED],
      events_requested: body.events_requested || [],
      events_delivered: body.events_requested || [REVOKED, DISABLED],
      description: body.description, status: "enabled",
      delivery: { method: body.delivery.method,
                  endpoint_url: body.delivery.endpoint_url ||
                                ROOT + "/poll" } };
    return [HttpStatus.CREATED, shown(tx.streams[made])];
  }
  if (req.method === "GET" && !id) {
    return [HttpStatus.OK, Object.keys(tx.streams).map(function (one) {
      return shown(tx.streams[one]);
    })];
  }
  if (!held) {
    return [HttpStatus.NOT_FOUND, { error: "no such stream" }];
  }
  if (req.method === "DELETE") {
    delete tx.streams[id];
    return [HttpStatus.NO_CONTENT, null];
  }
  if (req.method === "PATCH" || req.method === "PUT") {
    held.events_requested = body.events_requested || [];
    held.events_delivered = held.events_requested;
  }
  return [HttpStatus.OK, shown(held)];
}

function answerTo(req, url, body) {
  switch (url.pathname) {
    case "/jwks":
      return [HttpStatus.OK, { keys: [TX_JWK] }];
    case "/token":
      return [HttpStatus.OK, { access_token: "tx-token",
                               token_type: "Bearer", expires_in: 300 }];
    case "/stream":
      return streamCall(req, url, body);
    case "/status": {
      const id = url.searchParams.get("stream_id") || body.stream_id;
      const held = tx.streams[id];
      if (!held) {
        return [HttpStatus.NOT_FOUND, { error: "no such stream" }];
      }
      held.status = body.status || held.status;
      return [HttpStatus.OK, { stream_id: id, status: held.status }];
    }
    case "/subjects:add":
    case "/verify":
      return [HttpStatus.OK, {}];
    case "/subjects:remove":
      return [HttpStatus.NO_CONTENT, null];
    case "/poll":
      return [HttpStatus.OK,
              tx.polls.shift() || { sets: {}, moreAvailable: false }];
    default:
      if (/^\/\.well-known\/ssf-configuration/.test(url.pathname)) {
        return [HttpStatus.OK, { issuer: ISS, jwks_uri: ROOT + "/jwks",
          configuration_endpoint: ROOT + "/stream",
          status_endpoint: ROOT + "/status",
          add_subject_endpoint: ROOT + "/subjects:add",
          remove_subject_endpoint: ROOT + "/subjects:remove",
          verification_endpoint: ROOT + "/verify",
          delivery_methods_supported: [PUSH, POLL] }];
      }
      return [HttpStatus.NOT_FOUND, { error: "not here" }];
  }
}

// THE TRANSMITTER. A hot path, as above.
function transmitter(req, res) {
  const url = new URL(req.url, "http://x");
  const chunks = [];
  req.on("data", function (c) {
    chunks.push(c);
  });
  req.on("end", async function () {
    const text = Buffer.concat(chunks).toString("utf8");
    let body = {};
    try {
      body = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in transmitter(): " + ((e && e.message) || e));
    }
    const asked = { path: url.pathname, method: req.method, body: body,
                    query: url.searchParams,
                    auth: String(req.headers.authorization || "") };
    tx.requests.push(asked);
    const about = /^\/(stream|status|verify|subjects)/.test(url.pathname);
    if (about && asked.auth !== "Bearer tx-token") {
      res.writeHead(HttpStatus.UNAUTHORIZED);
      res.end();
      return;
    }
    if (about && tx.hold) {
      await tx.hold(asked);
    }
    const refuse = about ? tx.refuse : 0;
    const said = refuse ? [refuse, { error: "refused_by_partner" }]
                        : answerTo(req, url, body);
    if (tx.drop && req.method === "POST" && url.pathname === "/stream") {
      tx.drop = false;
      req.socket.destroy();
      return;
    }
    res.writeHead(said[0], { "content-type": "application/json" });
    res.end(said[1] === null ? "" : JSON.stringify(said[1]));
  });
}

function askedOf(method, path) {
  log.debug("Entering askedOf(). " + method + " " + path);
  log.debug("Leaving askedOf().");
  return tx.requests.filter(function (one) {
    return one.method === method && one.path === path;
  });
}

function signSet(event, subject, payload) {
  log.debug("Entering signSet(). " + event);
  const claims = { iss: ISS, aud: "realm-receiver",
    jti: nodeCrypto.randomBytes(8).toString("hex"),
    iat: Math.floor(Date.now() / 1000), sub_id: subject, events: {} };
  claims.events[event] = payload || {};
  const input = [{ alg: "ES256", kid: "tx-1", typ: "secevent+jwt" }, claims]
    .map(function (part) {
      return Buffer.from(JSON.stringify(part)).toString("base64url");
    }).join(".");
  const sig = nodeCrypto.sign("sha256", Buffer.from(input),
    { key: TX_KEY.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving signSet().");
  return { jti: claims.jti, jwt: input + "." + sig.toString("base64url") };
}

function api(path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(SP) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

function act(id, action, more) {
  log.debug("Entering act(). " + id + " " + action);
  log.debug("Leaving act().");
  return api("/federation/signals-" + action,
             Object.assign({ id: id }, more || {}));
}

function good(r, what) {
  log.debug("Entering good(). " + what);
  assert.strictEqual(r.status, HttpStatus.OK, what + ": " +
                     r.text.slice(0, 400));
  log.debug("Leaving good().");
  return r.json;
}

function bad(r, pattern) {
  log.debug("Entering bad(). " + pattern);
  assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text.slice(0, 400));
  assert.ok(pattern.test(r.text), r.text.slice(0, 400));
  assert.ok(!/STS-[A-Z]+-\d{4}/.test(r.text), r.text.slice(0, 400));
  log.debug("Leaving bad().");
}

async function relationship(id, settings) {
  log.debug("Entering relationship(). " + id);
  await K.ok(K.rb(SP) + "/admin-api/federation/create", { id: id,
    role: "service-provider", protocol: "oidc", peer: ISS },
  "created " + id);
  const all = Object.assign({ fedSsoUrl: ISS + "/authorize",
    fedClientId: "sign-in-client", fedResponseType: "id_token",
    fedJwks: JSON.stringify({ keys: [TX_JWK] }),
    fedSubjectPolicy: "pre-linked", fedSignalsEnabled: "TRUE",
    fedSignalsTokenUrl: ROOT + "/token",
    fedSignalsClientId: "realm-receiver",
    fedSignalsClientSecret: SECRET }, settings || {});
  for (const field of Object.keys(all)) {
    if (all[field] === null) {
      continue;
    }
    await K.ok(K.rb(SP) + "/admin-api/federation/set", { id: id,
      field: field, value: all[field] }, "set " + field);
  }
  await K.ok(K.rb(SP) + "/admin-api/federation/enable", { id: id },
             "enabled " + id);
  log.debug("Leaving relationship().");
}

async function report(query) {
  log.debug("Entering report().");
  const r = await api("/ssf/transmitters" + (query || ""));
  log.debug("Leaving report(). " + r.status);
  return good(r, "the report");
}

async function viewOf(id) {
  log.debug("Entering viewOf(). " + id);
  const all = (await report()).relationships;
  log.debug("Leaving viewOf().");
  return all.filter(function (one) {
    return one.relationship === id;
  })[0] || null;
}

// ----------------------------------------------------------------------- A
async function made() {
  log.debug("Entering made().");
  log.info("=== A. the stream made ===");
  await relationship("bare", { fedSignalsTokenUrl: null,
    fedSignalsClientId: null, fedSignalsClientSecret: null });
  tx.requests = [];
  const unready = await act("bare", "create-stream");
  const unasked = tx.requests.length;
  const none = await act("partner", "read-stream");
  const unknown = await act("nobody-here", "create-stream");
  K.check("A1. a stream is refused, and the partner not asked, until the " +
          "relationship can reach it; so is an act on a stream there is " +
          "not, and on no relationship", function () {
    bad(unready, /fedSignalsBearer|fedSignalsTokenUrl/);
    assert.strictEqual(unasked, 0);
    bad(none, /no stream yet/);
    bad(unknown, /nobody-here/);
  });
  tx.requests = [];
  const first = await act("partner", "create-stream");
  const second = await act("partner", "create-stream");
  K.check("A2. creating the stream discovers the partner on the way and " +
          "asks for poll delivery; a second is refused", function () {
    const signals = good(first, "create-stream").signals;
    assert.strictEqual(signals.streamId, "s-1");
    assert.strictEqual(signals.state, "streaming");
    assert.strictEqual(signals.streamDelivery, "poll");
    assert.strictEqual(signals.pollEndpoint, ROOT + "/poll");
    assert.ok(signals.discoveredAt, JSON.stringify(signals));
    const asked = askedOf("POST", "/stream");
    assert.strictEqual(asked.length, 1, JSON.stringify(tx.requests));
    assert.strictEqual(asked[0].body.delivery.method, POLL);
    assert.ok(/partner/.test(asked[0].body.description));
    bad(second, /already has stream s-1/);
    assert.ok(first.text.indexOf(SECRET) < 0);
    assert.ok(first.text.indexOf("tx-token") < 0);
  });
  log.debug("Leaving made().");
}

// ----------------------------------------------------------------------- B
async function managed() {
  log.debug("Entering managed().");
  log.info("=== B. the stream read and changed ===");
  await K.ok(K.rb(SP) + "/admin-api/federation/add-value", { id: "partner",
    field: "fedSignalsEvents", value: REVOKED }, "an event asked for");
  tx.requests = [];
  const updated = await act("partner", "update-stream");
  const read = await act("partner", "read-stream");
  K.check("B1. update-stream asks for the relationship's events, and " +
          "read-stream shows what the partner has", function () {
    good(updated, "update-stream");
    const patch = askedOf("PATCH", "/stream")[0];
    assert.deepStrictEqual(patch.body,
                           { stream_id: "s-1", events_requested: [REVOKED] });
    const out = good(read, "read-stream");
    assert.deepStrictEqual(out.signals.stream.events_requested, [REVOKED]);
    assert.strictEqual(out.answer.stream_id, "s-1");
    assert.strictEqual(askedOf("GET", "/stream")[0].query.get("stream_id"),
                       "s-1");
  });
  tx.requests = [];
  const wrong = await act("partner", "set-status", { status: "asleep" });
  const unasked = tx.requests.length;
  const paused = await act("partner", "set-status",
                           { status: "paused", reason: "a test" });
  tx.streams["s-1"].status = "enabled";
  const status = await act("partner", "read-status");
  K.check("B2. a status is one of the three, is set at the partner, and is " +
          "read back from it", function () {
    bad(wrong, /enabled/);
    assert.strictEqual(unasked, 0);
    assert.strictEqual(good(paused, "set-status").signals.streamStatus,
                       "paused");
    assert.deepStrictEqual(askedOf("POST", "/status")[0].body,
      { stream_id: "s-1", status: "paused", reason: "a test" });
    assert.strictEqual(good(status, "read-status").signals.streamStatus,
                       "enabled");
  });
  tx.requests = [];
  const subject = { format: "email", email: "somebody@example.com" };
  const shapeless = await act("partner", "add-subject", { subject: {} });
  const added = await act("partner", "add-subject", { subject: subject });
  const removed = await act("partner", "remove-subject",
                            { subject: subject });
  K.check("B3. a subject has a format, and is added and removed at the " +
          "partner", function () {
    bad(shapeless, /format/);
    good(added, "add-subject");
    good(removed, "remove-subject");
    assert.deepStrictEqual(askedOf("POST", "/subjects:add")[0].body,
      { stream_id: "s-1", subject: subject, verified: true });
    assert.deepStrictEqual(askedOf("POST", "/subjects:remove")[0].body,
      { stream_id: "s-1", subject: subject });
  });
  tx.requests = [];
  const asked = await act("partner", "verify");
  const state = (askedOf("POST", "/verify")[0] || { body: {} }).body.state;
  const event = signSet(VERIFICATION, { format: "opaque", id: "s-1" },
                        { state: state });
  tx.polls.push({ sets: { [event.jti]: event.jwt }, moreAvailable: false });
  const polled = await act("partner", "poll-now");
  K.check("B4. verify asks for an event with a state of its own, and the " +
          "poll that brings it says the stream is verified", function () {
    good(asked, "verify");
    assert.ok(state && state.length >= 16, String(state));
    assert.ok(asked.text.indexOf(state) < 0, "the state was shown");
    const out = good(polled, "poll-now");
    assert.strictEqual(out.polled.received, 1, polled.text.slice(0, 400));
    assert.strictEqual(out.polled.refused, 0);
    assert.ok(out.signals.verifiedAt, polled.text.slice(0, 400));
  });
  tx.refuse = HttpStatus.FORBIDDEN;
  const refused = await act("partner", "set-status", { status: "disabled" });
  tx.refuse = 0;
  const after = await viewOf("partner");
  K.check("B5. what the partner refuses is refused here, says why, and " +
          "changes nothing", function () {
    bad(refused, /refused_by_partner/);
    assert.strictEqual(after.streamStatus, "enabled");
    assert.strictEqual(after.streamId, "s-1");
    assert.ok(/set-status/.test(after.lastError), after.lastError);
  });
  log.debug("Leaving managed().");
}

// ----------------------------------------------------------------------- C
// The next request about a stream waits: `asked` says it came, `letGo`
// has it answered.
function holding() {
  log.debug("Entering holding().");
  const out = {};
  out.asked = new Promise(function (came) {
    const answered = new Promise(function (resolve) {
      out.letGo = resolve;
    });
    tx.hold = function (request) {
      tx.hold = null;
      came(request);
      return answered;
    };
  });
  log.debug("Leaving holding().");
  return out;
}

async function unhurried() {
  log.debug("Entering unhurried().");
  log.info("=== C. a partner that takes its time ===");
  let held = holding();
  let waiting = act("partner", "read-status");
  let over = false;
  waiting.then(function () {
    over = true;
  });
  await held.asked;
  const other = await api("/users/create", { username: "ssfp-other",
    invent: false, credential: "none", attributes: { cn: "Other", sn: "O" } });
  const before = over;
  held.letGo();
  const answered = await waiting;
  K.check("C1. another administrator's change is made while the partner is " +
          "still thinking", function () {
    good(other, "a person created meanwhile");
    assert.ok(!before, "the act was over already");
    good(answered, "read-status");
  });
  await relationship("doomed");
  good(await act("doomed", "create-stream"), "doomed's stream");
  held = holding();
  waiting = act("doomed", "update-stream");
  await held.asked;
  const gone = await api("/federation/delete", { id: "doomed" });
  held.letGo();
  const late = await waiting;
  const listed = await viewOf("doomed");
  await relationship("doomed");
  const anew = await viewOf("doomed");
  K.check("C2. an act whose relationship was deleted meanwhile is refused, " +
          "and one made again under its name inherits nothing", function () {
    good(gone, "delete");
    bad(late, /removed/);
    assert.strictEqual(listed, null, JSON.stringify(listed));
    assert.strictEqual(anew.streamId, "");
    assert.strictEqual(anew.state, "new");
    assert.strictEqual(anew.config, null);
  });
  log.debug("Leaving unhurried().");
}

// ----------------------------------------------------------------------- D
async function unanswered() {
  log.debug("Entering unanswered().");
  log.info("=== D. a creation nobody answered ===");
  await relationship("lost");
  const others = Object.keys(tx.streams);
  tx.requests = [];
  tx.drop = true;
  const r = await act("lost", "create-stream");
  const view = await viewOf("lost");
  const left = Object.keys(tx.streams).filter(function (id) {
    return others.indexOf(id) < 0;
  });
  K.check("D1. a stream whose creation was never answered is not taken for " +
          "one: it is looked for at the partner and deleted there",
          function () {
    bad(r, /did not create the stream/);
    assert.strictEqual(view.streamId, "");
    assert.strictEqual(askedOf("POST", "/stream").length, 1);
    assert.strictEqual(askedOf("DELETE", "/stream").length, 1,
                       JSON.stringify(tx.requests));
    assert.deepStrictEqual(left, []);
  });
  const again = await act("lost", "create-stream");
  K.check("D2. and it can then be made", function () {
    assert.ok(good(again, "create-stream").signals.streamId);
  });
  log.debug("Leaving unanswered().");
}

// ----------------------------------------------------------------------- E
function push(authorization, set) {
  log.debug("Entering push().");
  log.debug("Leaving push().");
  return K.send(K.rb(SP) + "/federation/signals/pushes",
    { method: "POST", raw: set.jwt, headers: { authorization: authorization,
      "content-type": "application/secevent+jwt" } });
}

async function pushed() {
  log.debug("Entering pushed().");
  log.info("=== E. a push stream ===");
  await relationship("pushes", { fedSignalsDelivery: "push" });
  tx.requests = [];
  const first = await act("pushes", "create-stream");
  const asked = (askedOf("POST", "/stream")[0] || { body: {} }).body.delivery;
  const about = { format: "email", email: "nobody@example.com" };
  const taken = await push(asked.authorization_header,
                           signSet(REVOKED, about));
  const stranger = await push("Bearer guessed", signSet(REVOKED, about));
  K.check("E1. a push stream is given this realm's address and a header; a " +
          "push with it is taken, and one with another is not", function () {
    good(first, "create-stream");
    assert.strictEqual(asked.method, PUSH);
    assert.ok(/\/federation\/signals\/pushes$/.test(asked.endpoint_url),
              asked.endpoint_url);
    assert.ok(/^Bearer .{32,}$/.test(asked.authorization_header));
    assert.strictEqual(taken.status, HttpStatus.ACCEPTED, K.shown(taken));
    assert.strictEqual(stranger.status, HttpStatus.UNAUTHORIZED,
                       K.shown(stranger));
  });
  const replaced = await act("pushes", "replace-stream");
  const put = (askedOf("PUT", "/stream")[0] || { body: {} }).body;
  const now = (put.delivery || {}).authorization_header;
  const old = await push(asked.authorization_header, signSet(REVOKED, about));
  const next = await push(now, signSet(REVOKED, about));
  const page = JSON.stringify(await report());
  K.check("E2. a replacement sends every property with a new header, and " +
          "the header before it is refused from then on; neither is shown",
          function () {
    good(replaced, "replace-stream");
    assert.ok(put.stream_id && put.description && put.delivery.endpoint_url,
              JSON.stringify(put));
    assert.notStrictEqual(now, asked.authorization_header);
    assert.strictEqual(old.status, HttpStatus.UNAUTHORIZED, K.shown(old));
    assert.strictEqual(next.status, HttpStatus.ACCEPTED, K.shown(next));
    [asked.authorization_header, now].forEach(function (header) {
      const bare = header.replace(/^Bearer /, "");
      [first.text, replaced.text, page].forEach(function (text) {
        assert.ok(text.indexOf(bare) < 0, "a push header was shown");
      });
    });
  });
  log.debug("Leaving pushed().");
}

// ----------------------------------------------------------------------- F
async function reported() {
  log.debug("Entering reported().");
  log.info("=== F. the report, and a block lifted ===");
  await K.ok(K.rb(SP) + "/admin-api/users/create", { username: "ssfp-alice",
    invent: false, credential: "none",
    attributes: { cn: "Alice", sn: "Ssfp" } }, "created alice");
  await K.ok(K.rb(SP) + "/admin-api/users/federation-link", {
    user: "ssfp-alice", relationship: "partner", subject: "ext-alice" },
  "linked alice");
  const event = signSet(DISABLED,
                        { format: "iss_sub", iss: ISS, sub: "ext-alice" });
  tx.polls.push({ sets: { [event.jti]: event.jwt }, moreAvailable: false });
  good(await act("partner", "poll-now"), "poll-now");
  const all = await report("?per=1");
  const only = await report("?relationship=partner");
  K.check("F1. the report has every partner whose signals are on, what " +
          "arrived newest first and paged, and who is blocked", function () {
    const ids = all.relationships.map(function (one) {
      return one.relationship;
    });
    ["partner", "pushes", "lost"].forEach(function (id) {
      assert.ok(ids.indexOf(id) >= 0, ids.join(", "));
    });
    assert.strictEqual(all.received.length, 1);
    assert.strictEqual(all.received[0].relationship, "partner");
    assert.ok(all.counts.received >= 4, JSON.stringify(all.counts));
    assert.strictEqual(all.paging.received.total, all.counts.received);
    assert.ok(only.counts.received < all.counts.received);
    assert.strictEqual(all.counts.blocks, 1, JSON.stringify(all.blocks));
    assert.strictEqual(all.blocks[0].username, "ssfp-alice");
    assert.ok(!isNaN(Date.parse(all.blocks[0].at)));
    assert.ok(JSON.stringify(all).indexOf(SECRET) < 0);
  });
  const lifted = await act("partner", "unblock", { user: "ssfp-alice" });
  const twice = await act("partner", "unblock", { user: "ssfp-alice" });
  const after = await report();
  K.check("F2. an administrator lifts a block once", function () {
    good(lifted, "unblock");
    bad(twice, /not blocked/);
    assert.strictEqual(after.counts.blocks, 0);
  });
  log.debug("Leaving reported().");
}

// ----------------------------------------------------------------------- G
async function deleted() {
  log.debug("Entering deleted().");
  log.info("=== G. the stream deleted ===");
  const pushes = (await viewOf("pushes")).streamId;
  // Gone at the partner already, which is what was asked for.
  delete tx.streams["s-1"];
  const gone = await act("partner", "delete-stream");
  const view = await viewOf("partner");
  tx.requests = [];
  const removed = await api("/federation/delete", { id: "pushes" });
  const late = await push("Bearer whatever", signSet(REVOKED,
    { format: "email", email: "nobody@example.com" }));
  const after = await report();
  K.check("G1. a stream the partner no longer has is deleted here too",
          function () {
    good(gone, "delete-stream");
    assert.strictEqual(view.streamId, "");
    assert.strictEqual(view.state, "discovered");
  });
  K.check("G2. a relationship deleted takes its stream at the partner with " +
          "it, what arrived from it, and its push address", function () {
    good(removed, "delete");
    const asked = askedOf("DELETE", "/stream");
    assert.strictEqual(asked.length, 1, JSON.stringify(tx.requests));
    assert.strictEqual(asked[0].query.get("stream_id"), pushes);
    assert.strictEqual(late.status, HttpStatus.NOT_FOUND, K.shown(late));
    assert.ok(!after.received.concat(after.relationships)
      .some(function (one) {
        return one.relationship === "pushes";
      }), JSON.stringify(after.received));
  });
  log.debug("Leaving deleted().");
}

async function test() {
  log.debug("Entering test().");
  const server = http.createServer(transmitter);
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  ROOT = "http://" + K.HOST + ":" + server.address().port;
  ISS = ROOT + "/realm/partner";
  try {
    SP = await K.realm("ssfp", "development", {
      "federation.outboundAllowHttp": "true",
      "ssf.actOnSignalsInDevelopment": "true" });
    await relationship("partner");
    await made();
    await managed();
    await unhurried();
    await unanswered();
    await pushed();
    await reported();
    await deleted();
  } finally {
    server.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 17);
