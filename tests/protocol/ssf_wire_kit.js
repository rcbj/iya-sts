// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: ssf_wire_kit.js
//
// ===========================================================================
// THE PLUMBING OF THE D12 SHARED SIGNALS JOBS (#444, phase 9) — A HELPER, NOT
// A JOB.
//
// The phase 9 jobs carry the in-process `tests/ssf_*.js` and `tests/caep_*.js`
// files over the wire. Each needs the same few things beside
// `oauth_wire_kit.js`'s: a receiver (an application with the Shared Signals
// scopes and a token of its own) that makes streams, polls and acknowledges;
// an RFC 8935 endpoint of this process that the service pushes to, which
// accepts, refuses or holds as it is told; a person signed in, whose session
// CAEP tracks; an event sent by an administrator; and a job of the scheduler
// run and waited for.
//
// THE ENDPOINT IS PLAIN HTTP at OUTBOUND_TEST_HOST, so a realm that pushes to
// it is a development realm with `ssf.pushAllowHttp` on (`pushing`).
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const assert = require("assert");
const http = require("http");
const HttpStatus = require('../../common/http_status');

const PREFIX = "https://schemas.openid.net/secevent/";
const CAEP = PREFIX + "caep/event-type/";
const RISC = PREFIX + "risc/event-type/";
const SSF = PREFIX + "ssf/event-type/";
const POLL = "urn:ietf:rfc:8936";
const PUSH = "urn:ietf:rfc:8935";
const SCOPE = "ssf.read ssf.manage";

function ssfKit(K) {
  const log = K.log;
  log.debug("Entering ssfKit().");

  // What a realm needs for its streams to be pushed to `endpoint()`.
  const pushing = { "ssf.pushAllowHttp": true, "ssf.pushTimeoutMs": 3000,
                    "ssf.pushRetryDelayMs": 10 };

  function api(id, path) {
    log.debug("Entering api().");
    log.debug("Leaving api().");
    return K.rb(id) + "/admin-api" + path;
  }

  // A GET of the management API that has to answer.
  async function read(id, path) {
    log.debug("Entering read(). " + path);
    const r = await K.send(api(id, path));
    assert.strictEqual(r.status, HttpStatus.OK, path + ": " + K.shown(r));
    log.debug("Leaving read().");
    return r.json;
  }

  // One request as whoever holds `token`, an access token or a whole
  // Authorization value.
  function as(id, token) {
    log.debug("Entering as().");
    const send = function (method, path, body) {
      log.debug("Entering send(). " + method + " " + path);
      log.debug("Leaving send().");
      return K.send(K.rb(id) + path, { method: method, json: body,
        headers: { Authorization: / /.test(token) ? token
          : "Bearer " + token } });
    };
    log.debug("Leaving as().");
    return {
      token: token,
      send: send,
      // A stream made for these events; the answer as it came.
      open: function (delivery, events, extra) {
        return send("POST", "/ssf/stream", Object.assign({
          delivery: delivery, events_requested: events }, extra || {}));
      },
      // One poll, answered at once.
      poll: function (stream, body) {
        return send("POST", "/ssf/poll", Object.assign({ stream_id: stream,
          returnImmediately: true }, body || {}));
      }
    };
  }

  function form(id, client, secret, extra) {
    log.debug("Entering form().");
    log.debug("Leaving form().");
    return K.send(K.rb(id) + "/oauth2/token", { form: Object.assign({
      client_id: client, client_secret: secret }, extra) });
  }

  // An application that may read and manage streams, with its own token.
  // `fields` are its entry's, the overrides of its streams' settings among
  // them.
  async function receiver(id, name, fields) {
    log.debug("Entering receiver(). " + name);
    const secret = "Ssf-" + K.rand(24);
    await K.app(id, name, Object.assign({ oauthClientId: [name],
      oauthClientSecret: secret,
      oauthTokenEndpointAuthMethod: "client_secret_post",
      oauthAllowedScope: SCOPE.split(" "),
      oauthRedirectUri: ["https://" + name + ".example/cb"] }, fields || {}),
    { kind: "oauth2-client", protocols: ["oauth2", "oidc", "ssf"] });
    for (const role of ["SSF_READ", "SSF_MANAGE"]) {
      await K.ok(api(id, "/roles/add-member"), { role: role,
        kind: "application", member: name }, name + " in " + role);
    }
    const issued = await form(id, name, secret,
      { grant_type: "client_credentials", scope: SCOPE });
    assert.strictEqual(issued.status, HttpStatus.OK, K.shown(issued));
    log.debug("Leaving receiver().");
    return Object.assign(as(id, issued.json.access_token),
                         { name: name, secret: secret });
  }

  // A stream that has to be made: its id.
  async function stream(one, delivery, events, extra) {
    log.debug("Entering stream().");
    const r = await one.open(delivery, events, extra);
    assert.strictEqual(r.status, HttpStatus.CREATED, K.shown(r));
    log.debug("Leaving stream(). " + r.json.stream_id);
    return r.json.stream_id;
  }

  // Every SET waiting on a poll stream, read and acknowledged.
  async function drain(one, stream) {
    log.debug("Entering drain(). " + stream);
    const sets = [];
    let ack = [];
    for (let round = 0; round < 60; round += 1) {
      const r = await one.poll(stream, { ack: ack, maxEvents: 100 });
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      ack = Object.keys(r.json.sets);
      if (!ack.length) {
        break;
      }
      ack.forEach(function (jti) {
        sets.push(decode(r.json.sets[jti]));
      });
    }
    log.debug("Leaving drain(). " + sets.length);
    return sets;
  }

  function pushTo(url) {
    log.debug("Entering pushTo().");
    log.debug("Leaving pushTo().");
    return { method: PUSH, endpoint_url: url };
  }

  // A SET, read and not verified.
  function decode(token) {
    log.debug("Entering decode().");
    const part = String(token).split(".").slice(0, 2).map(function (one) {
      return JSON.parse(Buffer.from(one, "base64url").toString("utf8"));
    });
    log.debug("Leaving decode().");
    return { header: part[0], claims: part[1], token: String(token) };
  }

  // THE ENDPOINT. Every SET pushed is in `got`, with the path it came to;
  // `answer` is the status given, `delay` how many milliseconds it takes, and
  // while `holds` is true an answer waits for release().
  async function endpoint() {
    log.debug("Entering endpoint().");
    const waiting = [];
    const self = { got: [], answer: HttpStatus.ACCEPTED, delay: 0,
                   holds: false };
    const server = http.createServer(function (req, res) {
      let text = "";
      req.on("data", function (chunk) {
        text += chunk;
      });
      req.on("end", function () {
        self.got.push(Object.assign({ path: req.url }, decode(text)));
        const say = function () {
          res.writeHead(self.answer,
                        { "content-type": "application/json" });
          res.end(self.answer === HttpStatus.ACCEPTED ? ""
            : JSON.stringify({ err: "invalid_request", description: "no" }));
        };
        if (self.holds) {
          waiting.push(say);
        } else {
          setTimeout(say, self.delay);
        }
      });
    });
    await new Promise(function (resolve) {
      server.listen(0, "0.0.0.0", resolve);
    });
    const origin = "http://" + K.HOST + ":" + server.address().port;
    log.debug("Leaving endpoint(). " + origin);
    return Object.assign(self, {
      at: function (path) {
        return origin + path;
      },
      // What came to one path.
      to: function (path) {
        return self.got.filter(function (one) {
          return one.path === path;
        });
      },
      release: function () {
        waiting.splice(0).forEach(function (say) {
          say();
        });
      },
      close: function () {
        self.holds = false;
        self.release();
        server.closeAllConnections();
        server.close();
      }
    });
  }

  // A person signed in to each of these receivers in ONE session, by the code
  // flow with the codes redeemed, and the session's id as CAEP's register holds
  // it. A stream is told only of the sessions its own application is part of
  // (`ssf.applicationStreamScope`). `scope` is asked for as well as openid, and
  // `tokens` and `idTokens` are the person's in the receivers' order; `sub` is
  // who the last ID Token names.
  async function session(id, receivers, username, password, scope) {
    log.debug("Entering session(). " + username);
    const b = K.browser();
    const tokens = [];
    const idTokens = [];
    let sub = "";
    for (const one of receivers) {
      const pkce = K.pkce();
      const callback = "https://" + one.name + ".example/cb";
      let r = await b.go(K.rb(id) + "/oauth2/authorize?" +
        new URLSearchParams({ response_type: "code", client_id: one.name,
          redirect_uri: callback, state: "s",
          scope: "openid" + (scope ? " " + scope : ""), nonce: K.rand(8),
          code_challenge: pkce.challenge, code_challenge_method: "S256" }));
      if (!K.answerAt(r, callback)) {
        r = await K.signIn(id, b, r, username, password);
      }
      const answer = K.answerAt(r, callback);
      assert.ok(answer && answer.get("code"), "no code: " + K.shown(r));
      const issued = await form(id, one.name, one.secret, {
        grant_type: "authorization_code", code: answer.get("code"),
        redirect_uri: callback, code_verifier: pkce.verifier });
      assert.strictEqual(issued.status, HttpStatus.OK, K.shown(issued));
      tokens.push(issued.json.access_token);
      idTokens.push(issued.json.id_token);
      sub = decode(issued.json.id_token).claims.sub;
    }
    const known = await until(async function () {
      const all = await read(id, "/caep/sessions?per=100&sessq=" +
                             encodeURIComponent(username));
      return all.shown.sessions[0];
    });
    assert.ok(known, "CAEP tracks no session of " + username);
    log.debug("Leaving session().");
    return { browser: b, id: known.sessionId, tokens: tokens,
             idTokens: idTokens, sub: sub };
  }

  // Asks until the answer is one, for `ms`; whatever it was last.
  async function until(ask, ms) {
    log.debug("Entering until().");
    const ends = Date.now() + (ms || 10000);
    let found = await ask();
    while (!found && Date.now() < ends) {
      await K.sleep(150);
      found = await ask();
    }
    log.debug("Leaving until(). " + !!found);
    return found;
  }

  // An event an administrator sends: the answer as it came.
  function emit(id, family, body) {
    log.debug("Entering emit(). " + family);
    log.debug("Leaving emit().");
    return K.send(api(id, "/" + family + "/emit"), { json: body });
  }

  // The answer's report of what was sent to one receiver, whose streams are
  // addressed to its name.
  function reportOf(r, one) {
    log.debug("Entering reportOf().");
    log.debug("Leaving reportOf().");
    return ((r.json && r.json.reports) || []).filter(function (report) {
      return ((report && report.claims) || {}).aud === one.name;
    })[0] || {};
  }

  // What the dead-letter queues of a realm hold, as the console reads it.
  function letters(id, query) {
    log.debug("Entering letters().");
    log.debug("Leaving letters().");
    return read(id, "/ssf/dead-letters?per=100" + (query ? "&" + query : ""));
  }

  // The report's row of one stream, or nothing: a stream that delivers and
  // holds no letter has none.
  async function stateOf(id, stream) {
    log.debug("Entering stateOf(). " + stream);
    const all = await letters(id, "dlstream=" + encodeURIComponent(stream));
    log.debug("Leaving stateOf().");
    return all.streams.filter(function (row) {
      return row.stream_id === stream;
    })[0] || { state: "none", held: 0 };
  }

  // A job of the scheduler, run in a realm and waited for.
  async function runJob(id, job) {
    log.debug("Entering runJob(). " + job);
    const r = await K.send(api(id, "/scheduler/run"),
                           { json: { job: job, realm: id } });
    assert.ok(r.json && r.json.ok, job + " was not queued: " + K.shown(r));
    const detail = await until(async function () {
      const d = await K.send(api(id, "/scheduler?run=" +
                                     encodeURIComponent(r.json.runId)));
      const now = (d.json && d.json.detail) || {};
      return /^(succeeded|failed)$/.test(now.state) ? now : null;
    }, 30000);
    assert.ok(detail && detail.state === "succeeded",
              job + " did not succeed: " + JSON.stringify(detail));
    log.debug("Leaving runJob().");
    return detail;
  }

  log.debug("Leaving ssfKit().");
  return { CAEP: CAEP, RISC: RISC, SSF: SSF, POLL: { method: POLL },
           SCOPE: SCOPE, pushing: pushing, api: api, read: read, as: as,
           form: form, receiver: receiver, stream: stream, pushTo: pushTo,
           drain: drain,
           decode: decode, endpoint: endpoint, session: session,
           until: until, emit: emit, reportOf: reportOf,
           letters: letters, stateOf: stateOf, runJob: runJob };
}

module.exports = { ssfKit: ssfKit };
