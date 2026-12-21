// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_operator_emit.js
//
// ===========================================================================
// AN EVENT AN OPERATOR SENDS TO A PUSH STREAM, OVER `/admin-api` (#1590).
//
// From P6 until this file, POST /admin-api/caep/emit to a push stream
// answered 500: the push waited for the operation's commit, the report said
// `deferred`, and the answer's closed model has no such member
// (STS-API-0139). The operation was then rolled back, so the event never
// left either. Every test that emitted used a poll stream.
//
// The whole stack in a child process, over HTTP, so that each answer is held
// to its model, with a receiver of this file's own:
//
//   A  caep/emit and risc/emit: 200, the report says delivered, and the
//      receiver HAS the event when the answer arrives
//   B  a receiver that refuses: the answer says so, and the operation stands
//      (the SET is a dead letter)
//   C  CONCURRENCY: twenty at once about one session to one stream all
//      answer 200, each delivered once. Three answered 503 for an event that
//      HAD been delivered, while a push's outcome was written to the
//      stream's row inside the operation
//   D  a RISC event ANOTHER OPERATION raises (an emergency key rotation's)
//      waits for that operation: never sent when it is rolled back
//   E  an announcement answers within its model
//
// In process: a stack's push goes over TLS to a peer a product instance
// refuses to dial. Over the wire, the conformance suite's caep-push plan
// (`tests/protocol/sts_ssf_oidf_conformance.js`) emits to one, and found this.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const path = require('path');

const HttpStatus = require('../common/http_status.js');
const log = require('bunyan').createLogger({ name: 'ssf_operator_emit',
  level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 8;
const PERSON = 'soe-person';

function post(port, route, body) {
  log.debug("Entering post(). " + route);
  log.debug("Leaving post().");
  return new Promise(function (resolve, reject) {
    const raw = JSON.stringify(body);
    const req = http.request({ host: '127.0.0.1', port: port, path: route,
      method: 'POST', agent: false,
      headers: { 'content-type': 'application/json',
                 'content-length': Buffer.byteLength(raw) } },
                             function (res) {
      let text = '';
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        let json = {};
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in post(): " + ((e && e.message) || e));
        }
        resolve({ status: res.statusCode, json: json,
                  text: text.slice(0, 400) });
      });
    });
    req.on('error', reject);
    req.end(raw);
  });
}

// An RFC 8935 receiver: what it was pushed, by jti, and the status it gives.
async function receiver() {
  log.debug("Entering receiver().");
  const held = { jtis: [], status: HttpStatus.ACCEPTED, url: '' };
  const server = http.createServer(function (req, res) {
    let text = '';
    req.on('data', function (chunk) {
      text += chunk;
    });
    req.on('end', function () {
      if (held.status === HttpStatus.ACCEPTED) {
        held.jtis.push(JSON.parse(Buffer.from(text.split('.')[1],
                                              'base64url')).jti);
      }
      res.statusCode = held.status;
      res.end();
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  held.url = 'http://127.0.0.1:' + server.address().port + '/events';
  log.debug("Leaving receiver().");
  return held;
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    const app = require('../common/app');
    require('../common/protocol_stack');
    const config = require('../common/config');
    const authn = require('../authn/authn');
    const ldap = require('../ldap/ldap_server');
    const ssf = require('../ssf/ssf');
    const streams = require('../ssf/ssf_streams');
    const writeScope = require('../persistence/write_scope');
    config.setOverride('ssf.pushAllowHttp', true);
    // The caller is not what is asked about here.
    config.setOverride('adminApi.authRequired', false);
    const far = await receiver();
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;

    ldap.createUser(PERSON, { invent: false });
    const session = authn.startSession({ set: function () {}, req: null },
      PERSON, ['pwd'], '1', 'ssf_operator_emit');
    const made = streams.createStream({
      delivery: { method: 'urn:ietf:rfc:8935', endpoint_url: far.url },
      events_requested: [
        'https://schemas.openid.net/secevent/caep/event-type/' +
          'session-revoked',
        'https://schemas.openid.net/secevent/risc/event-type/' +
          'account-disabled',
        'https://schemas.openid.net/secevent/risc/event-type/' +
          'sessions-revoked'] },
      { issuer: 'https://sts.test', principal: 'soe-receiver',
        audience: 'https://receiver.test/soe' });
    const id = made.stream && made.stream.stream_id;
    const CAEP = { type: 'session-revoked',
                   session_id: session && session.id };
    const RISC = { type: 'account-disabled', account_id: PERSON };

    for (const one of [['caep', CAEP], ['risc', RISC]]) {
      far.jtis.length = 0;
      const got = await post(port, '/admin-api/' + one[0] + '/emit', one[1]);
      const mine = (got.json.reports || []).filter(function (r) {
        return r.delivered;
      });
      check(got.status === HttpStatus.OK && mine.length >= 1 &&
            far.jtis.indexOf(mine[0].jti) >= 0, 'A. ' + one[0] + '/emit to ' +
            'a push stream answers 200 and the receiver already has it',
            got.status + ' ' + got.text + ' ' + JSON.stringify(made.errors));
    }

    far.status = HttpStatus.BAD_REQUEST;
    const refused = await post(port, '/admin-api/risc/emit',
      { type: 'sessions-revoked', account_id: PERSON });
    far.status = HttpStatus.ACCEPTED;
    const letter = (refused.json.reports || []).filter(function (r) {
      return r.deadLettered;
    })[0] || {};
    // This service's own streams may take the event, which makes it a 200.
    check((refused.status === HttpStatus.OK ||
           refused.status === HttpStatus.BAD_REQUEST) && letter.jti &&
          letter.why, 'B. a receiver that refuses is in the answer, with why',
          refused.status + ' ' + refused.text);
    check(streams.getStream(id).counters.deadLettered === 1, 'B. and the ' +
          'operation stands: the event is a dead letter of the stream',
          JSON.stringify(streams.getStream(id).counters));

    far.jtis.length = 0;
    const all = await Promise.all(Array.from({ length: 20 }, function () {
      return post(port, '/admin-api/caep/emit', CAEP);
    }));
    check(all.every(function (one) {
      return one.status === HttpStatus.OK;
    }) && far.jtis.length === 20 && new Set(far.jtis).size === 20,
          'C. twenty at once all answer 200, each delivered once',
          all.map(function (one) {
            return one.status;
          }).join(' ') + ' / ' + far.jtis.length);

    const raised = async function (how) {
      far.jtis.length = 0;
      const unit = writeScope.begin('soe ' + how, null);
      await writeScope.run(unit, function () {
        return ssf.riscAction('emit', { type: 'sessions-revoked',
          account_id: PERSON }, { raised: true });
      });
      const early = far.jtis.length;
      writeScope.end(unit, how, 'the test');
      await new Promise(function (resolve) {
        setTimeout(resolve, 500);
      });
      return early + ' ' + far.jtis.length;
    };
    const aborted = await raised('abort');
    const committed = await raised('commit');
    check(aborted === '0 0', 'D. an event another operation raises is never ' +
          'sent when that operation is rolled back', aborted);
    check(committed === '0 1', 'D. and is sent once it commits', committed);

    const said = await post(port, '/admin-api/broadcast/send',
      { message: 'A test', surfaces: ['admin-console'] });
    check(said.status === HttpStatus.OK ||
          said.status === HttpStatus.BAD_REQUEST, 'E. an announcement ' +
          'answers within its model', said.status + ' ' + said.text);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { SSF_OPERATOR_EMIT_CHILD: '1' }),
    cwd: path.join(__dirname, '..'), encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS, 'every assertion of the child ran');
  if (!rows.length) {
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_operator_emit',
  describe: 'an event an operator sends to a push stream over /admin-api is ' +
            'delivered and answered within its model (#1590); one another ' +
            'operation raises waits for its commit',
  run: run
};

if (process.env.SSF_OPERATOR_EMIT_CHILD === '1') {
  childMain();
}
