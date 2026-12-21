// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: method_refusal.js
//
// ===========================================================================
// A METHOD THE MATCHED ROUTE DOES NOT IMPLEMENT IS 405 (ASVS 5.0.0 4.1.4).
//
// The check uses a private express app. Installing the refusal on the
// shared common/app would see every route later tests register, and a
// second install is a no-op, so those tests would be answering 405.
// ===========================================================================

const fs = require('fs');
const http = require('http');
const path = require('path');
const express = require('express');
const MethodRefusal = require('../common/method_refusal');

const log = require('bunyan').createLogger({ name: 'method_refusal',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const BODY = 'The method is not allowed for this resource.\n';

function read(rel) {
  log.debug("Entering read().");
  const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  log.debug("Leaving read().");
  return text;
}

function ask(app, method, urlPath) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return new Promise(function (resolve, reject) {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', function () {
      const port = server.address().port;
      const req = http.request({
        host: '127.0.0.1', port: port, method: method, path: urlPath
      }, function (res) {
        const chunks = [];
        res.on('data', function (chunk) {
          chunks.push(chunk);
        });
        res.on('end', function () {
          server.close(function () {
            resolve({
              status: res.statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8')
            });
          });
        });
      });
      req.on('error', function (err) {
        server.close(function () {
          reject(err);
        });
      });
      req.end();
    });
  });
}

function sendOk(req, res) {
  log.debug("Entering sendOk().");
  res.statusCode = HttpStatus.OK;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end('ok');
  log.debug("Leaving sendOk().");
}

async function run(t) {
  log.debug("Entering run().");
  const only = express();
  only.get('/only', sendOk);
  MethodRefusal.install(only);
  const got = await ask(only, 'GET', '/only');
  const head = await ask(only, 'HEAD', '/only');
  const posted = await ask(only, 'POST', '/only');
  const traced = await ask(only, 'TRACE', '/only');
  t.check(got.status === HttpStatus.OK && got.body === 'ok' && head
    .status === HttpStatus.OK,
          'GET and HEAD on a GET route stay 200',
          JSON.stringify({ got: got.status, head: head.status }));
  t.check(posted.status === HttpStatus.METHOD_NOT_ALLOWED && posted.headers
    .allow === 'GET, HEAD' &&
          posted.body === BODY &&
          posted.body.indexOf('STS-HTTP') < 0 &&
          posted.body.indexOf('/only') < 0 &&
          String(posted.headers['content-type'] || '')
            .indexOf('text/plain') === 0 &&
          posted.headers['cache-control'] === 'no-store' &&
          String(posted.headers['content-security-policy'] || '')
            .indexOf("frame-ancestors 'none'") >= 0,
          'POST on that route is 405 Allow GET, HEAD, with the fixed body',
          JSON.stringify({ status: posted.status, headers: posted.headers,
                           body: posted.body }));
  t.check(traced.status === HttpStatus.METHOD_NOT_ALLOWED && traced.headers
    .allow === 'GET, HEAD' &&
          traced.headers.allow.indexOf('TRACE') < 0,
          'TRACE on that route is 405 and is not itself allowed',
          JSON.stringify(traced.headers));
  const missing = await ask(only, 'TRACE', '/no-such-method-refusal');
  const missingGet = await ask(only, 'GET', '/no-such-method-refusal');
  t.check(missing.status === HttpStatus.NOT_FOUND && missing.body
    .indexOf('Cannot TRACE') >= 0 &&
          missingGet.status === HttpStatus.NOT_FOUND &&
          missingGet.body.indexOf('Cannot GET') >= 0,
          'TRACE and GET on a path no route matches stay 404',
          JSON.stringify({ trace: missing.status, get: missingGet.status,
                           traceBody: missing.body.slice(0, 80) }));

  const both = express();
  both.get('/both', sendOk);
  both.post('/both', sendOk);
  MethodRefusal.install(both);
  const put = await ask(both, 'PUT', '/both');
  t.check(put.status === HttpStatus.METHOD_NOT_ALLOWED && put.headers
    .allow === 'GET, HEAD, POST',
          'the Allow list is the union, with HEAD beside GET',
          put.headers.allow);

  const starred = express();
  starred.options('*', sendOk);
  starred.get('/only', sendOk);
  MethodRefusal.install(starred);
  const nope = await ask(starred, 'POST', '/nope');
  const onlyPost = await ask(starred, 'POST', '/only');
  t.check(nope.status === HttpStatus.NOT_FOUND && onlyPost
    .status === HttpStatus.METHOD_NOT_ALLOWED &&
          onlyPost.headers.allow === 'GET, HEAD',
          'a catch-all OPTIONS does not turn an unknown path into 405',
          JSON.stringify({ nope: nope.status, only: onlyPost.status,
                           allow: onlyPost.headers.allow }));

  const token = express();
  token.post('/:as/oauth2/token', sendOk);
  MethodRefusal.install(token);
  const nested = await ask(token, 'GET', '/foo/oauth2/token');
  const bare = await ask(token, 'GET', '/oauth2/token');
  const nestedPost = await ask(token, 'POST', '/foo/oauth2/token');
  t.check(nested.status === HttpStatus.METHOD_NOT_ALLOWED && nested.headers
    .allow === 'POST' &&
          bare.status === HttpStatus.NOT_FOUND && nestedPost
            .status === HttpStatus.OK &&
          nestedPost.body === 'ok',
          'GET /:as/oauth2/token is 405 Allow POST, and the bare path is 404',
          JSON.stringify({ nested: nested.status, allow: nested.headers.allow,
                           bare: bare.status, post: nestedPost.status }));

  const twice = express();
  twice.get('/only', sendOk);
  const before = twice._router.stack.length;
  MethodRefusal.install(twice);
  const mid = twice._router.stack.length;
  MethodRefusal.install(twice);
  const after = twice._router.stack.length;
  t.check(mid === before + 1 && after === mid,
          'a second install adds no middleware',
          JSON.stringify({ before: before, mid: mid, after: after }));

  const stack = read('common/protocol_stack.ts');
  const exceptions = stack.lastIndexOf('answerExceptions(app)');
  const installed = stack.lastIndexOf(
    "require('./method_refusal').install(app)");
  t.check(exceptions >= 0 && installed > exceptions,
          'the stack installs the refusal after the response-model handler',
          JSON.stringify({ exceptions: exceptions, installed: installed }));
  const debuggerSrc = read('debugger/debugger_server.ts');
  const refusalAt = debuggerSrc.indexOf('MethodRefusal.install(app)');
  const staticAt = debuggerSrc.indexOf('function staticSite');
  t.check(refusalAt >= 0 && staticAt > refusalAt,
          'the debugger installs the refusal before its static handler',
          JSON.stringify({ refusalAt: refusalAt, staticAt: staticAt }));
  const cors = read('common/cors.js');
  const preflightAt = cors.indexOf('function preflight()');
  const requireAt = cors.indexOf("require('./method_refusal')");
  t.check(preflightAt >= 0 && requireAt > preflightAt &&
          cors.slice(0, preflightAt).indexOf(
            "require('./method_refusal')") < 0,
          'cors requires the refusal inside preflight, not at load',
          JSON.stringify({ preflightAt: preflightAt, requireAt: requireAt }));
  const refusal = read('common/method_refusal.ts');
  t.check(!/require\(['"]\.\/cors['"]\)/.test(refusal) &&
          refusal.indexOf('audit.failure(') < 0,
          'the refusal does not require cors and does not audit twice');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'method_refusal',
  describe: 'a method the matched route does not implement is 405',
  run: run
};
