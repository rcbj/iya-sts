// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: response_handler.js
//
// ===========================================================================
// EVERY RESPONSE LEAVES THROUGH ResponseHandler, AND A PLUG-IN CAN ADD A
// HEADER OR AN ERROR HANDLER WITHOUT CHANGING TODAY'S ANSWER.
//
// With nothing registered the bytes stay what the existing doors write.
// A header contributor may add a header and may not replace one the
// security doors own, one already set, or one whose value would split a
// line. An error handler runs before the built-in (or after it, when it
// says so) and a throw is contained, so the built-in still answers.
// ===========================================================================

const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const express = require('express');

const log = require('bunyan').createLogger({ name: 'response_handler',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const PREFIX = 'response-handler-test-';
const HOOKS = [];
let emittedDir = '';

// The image has common/<base>.js beside the source. A host checkout does
// not, and writing one there is what the build refuses, so this run
// compiles the two leaves into a temporary directory and removes it.
function compileLeaves() {
  log.debug("Entering compileLeaves().");
  if (emittedDir) {
    log.debug("Leaving compileLeaves(). Already compiled.");
    return emittedDir;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),
                                        'sts-response-handler-'));
  const tsc = path.join(ROOT, 'tests', 'node_modules', '.bin', 'tsc');
  const result = spawnSync(tsc, [
    '--ignoreConfig', '--pretty', 'false',
    '--outDir', dir,
    '--rootDir', ROOT,
    '--module', 'commonjs',
    '--target', 'es2022',
    '--skipLibCheck',
    '--strict', 'false',
    path.join(ROOT, 'common', 'response_handler.ts'),
    path.join(ROOT, 'common', 'http_status.ts')
  ], { encoding: 'utf8' });
  if (result.status !== 0) {
    const detail = String(result.stdout || '') +
      String(result.stderr || '');
    fs.rmSync(dir, { recursive: true, force: true });
    log.debug("Leaving compileLeaves(). The compiler failed.");
    throw new Error('could not compile the handler: ' + detail);
  }
  emittedDir = dir;
  log.debug("Leaving compileLeaves().");
  return dir;
}

function forgetEmitted() {
  log.debug("Entering forgetEmitted().");
  if (emittedDir) {
    fs.rmSync(emittedDir, { recursive: true, force: true });
    emittedDir = '';
  }
  log.debug("Leaving forgetEmitted().");
}

function loadLeaf(base) {
  log.debug("Entering loadLeaf().");
  const compiled = path.join(ROOT, 'common', base + '.js');
  if (fs.existsSync(compiled)) {
    const loaded = require(compiled);
    log.debug("Leaving loadLeaf(). Compiled.");
    return loaded;
  }
  // The emit lives under a temporary directory, so a relative require
  // would not find common/, and a package would not find node_modules.
  const file = path.join(compileLeaves(), 'common', base + '.js');
  const text = fs.readFileSync(file, 'utf8').replace(
    /require\((['"])\.\//g, function (match, quote) {
      return 'require(' + quote + path.join(ROOT, 'common') + '/';
    });
  const preamble = 'module.paths.push(' +
    JSON.stringify(path.join(ROOT, 'node_modules')) + ');\n' +
    'module.paths.push(' +
    JSON.stringify(path.join(ROOT, 'tests', 'node_modules')) + ');\n';
  const wrapped = path.join(path.dirname(file), base + '.wrapped.js');
  fs.writeFileSync(wrapped, preamble + text);
  // config.js loads write_scope.js, which names a status. On a checkout
  // that require looks for common/http_status.js, which only the image
  // has. The leaf this run already compiled is the same file.
  const statusJs = path.join(compileLeaves(), 'common', 'http_status.js');
  const Module = require('module');
  const orig = Module._resolveFilename;
  Module._resolveFilename = function (request) {
    const name = String(request);
    if (name === '../common/http_status' || name === './http_status' ||
        name.endsWith('/common/http_status')) {
      return statusJs;
    }
    return orig.apply(this, arguments);
  };
  let loaded;
  try {
    loaded = require(wrapped);
  } finally {
    Module._resolveFilename = orig;
  }
  log.debug("Leaving loadLeaf(). Compiled for this run.");
  return loaded;
}

let ResponseHandler;
let HttpStatus;
try {
  ResponseHandler = loadLeaf('response_handler');
  HttpStatus = loadLeaf('http_status');
} finally {
  forgetEmitted();
}

function read(rel) {
  log.debug("Entering read().");
  const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  log.debug("Leaving read().");
  return text;
}

function useHeader(name, fn) {
  log.debug("Entering useHeader().");
  const full = PREFIX + name;
  HOOKS.push(['h', full]);
  ResponseHandler.registerHeader(full, fn);
  log.debug("Leaving useHeader().");
  return full;
}

function useError(name, fn, where) {
  log.debug("Entering useError().");
  const full = PREFIX + name;
  HOOKS.push(['e', full]);
  ResponseHandler.registerErrorHandler(full, fn, where);
  log.debug("Leaving useError().");
  return full;
}

function dropHook(kind, full) {
  log.debug("Entering dropHook().");
  for (let i = HOOKS.length - 1; i >= 0; i--) {
    if (HOOKS[i][0] === kind && HOOKS[i][1] === full) {
      HOOKS.splice(i, 1);
    }
  }
  log.debug("Leaving dropHook().");
}

function clearHooks() {
  log.debug("Entering clearHooks().");
  HOOKS.forEach(function (pair) {
    if (pair[0] === 'h') {
      ResponseHandler.unregisterHeader(pair[1]);
    } else {
      ResponseHandler.unregisterErrorHandler(pair[1]);
    }
  });
  HOOKS.length = 0;
  log.debug("Leaving clearHooks().");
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

function answerOk(req, res) {
  log.debug("Entering answerOk().");
  res.setHeader('Content-Security-Policy', "default-src 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.statusCode = HttpStatus.OK;
  res.end('ok');
  log.debug("Leaving answerOk().");
}

function contributeProbe(req, set) {
  log.debug("Entering contributeProbe().");
  set('X-Response-Handler', 'present');
  set('Content-Security-Policy', "default-src 'self'");
  set('X-Content-Type-Options', 'sniff');
  set('Not A Token', 'no');
  log.debug("Leaving contributeProbe().");
}

async function checkWire(t) {
  log.debug("Entering checkWire().");
  const app = express();
  app.use(function (req, res, next) {
    ResponseHandler.bind(req, res);
    next();
  });
  app.get('/ok', answerOk);
  useHeader('banner', contributeProbe);
  const withHook = await ask(app, 'GET', '/ok');
  const banner = PREFIX + 'banner';
  ResponseHandler.unregisterHeader(banner);
  dropHook('h', banner);
  const without = await ask(app, 'GET', '/ok');
  t.check(withHook.status === HttpStatus.OK && withHook.body === 'ok' &&
          withHook.headers['x-response-handler'] === 'present' &&
          withHook.headers['content-security-policy'] ===
            "default-src 'none'" &&
          withHook.headers['x-content-type-options'] === 'nosniff',
          'a registered header is added and a protected header stays',
          JSON.stringify({
            status: withHook.status,
            csp: withHook.headers['content-security-policy'],
            xcto: withHook.headers['x-content-type-options'],
            added: withHook.headers['x-response-handler']
          }));
  t.check(without.status === HttpStatus.OK &&
          without.headers['x-response-handler'] === undefined &&
          without.headers['content-security-policy'] ===
            "default-src 'none'",
          'with the contributor removed the added header is absent',
          JSON.stringify({
            added: without.headers['x-response-handler'],
            csp: without.headers['content-security-policy']
          }));
  log.debug("Leaving checkWire().");
}

function checkLines(t) {
  log.debug("Entering checkLines().");
  t.equal(ResponseHandler.extraLines({}), '',
          'no contributor leaves a raw response unchanged');
  useHeader('lines', function (req, set) {
    set('X-One', 'a\r\nb');
    set('Content-Security-Policy', 'nope');
    set('X-Content-Type-Options', 'sniff');
    set('Not A Token', 'x');
    set('X-Long', 'y'.repeat(8193));
    set('X-Fit', 'z'.repeat(8192));
  });
  useHeader('lines-next', function (req, set) {
    set('X-One', 'second');
    set('X-Two', 'kept');
  });
  useHeader('lines-throws', function () {
    throw new Error('contributor');
  });
  const lines = ResponseHandler.extraLines({ method: 'GET', url: '/' });
  const names = lines.split('\r\n').filter(function (line) {
    return line !== '';
  }).map(function (line) {
    return line.split(':')[0];
  });
  t.check(names.join(',') === 'X-One,X-Fit,X-Two' &&
          lines.indexOf('X-One: ab\r\n') === 0 &&
          lines.indexOf('second') < 0 &&
          lines.indexOf('Content-Security-Policy') < 0 &&
          lines.indexOf('X-Long') < 0 &&
          lines.indexOf('Not A Token') < 0,
          'raw lines keep the first value, strip breaks, and drop ' +
          'blocked, long and illegal names',
          lines.replace(/z+/g, 'z...'));
  clearHooks();
  t.equal(ResponseHandler.extraLines({}), '',
          'removing the contributors restores an empty splice');
  log.debug("Leaving checkLines().");
}

function checkPrepare(t) {
  log.debug("Entering checkPrepare().");
  let sets = 0;
  const quiet = {
    headersSent: false,
    getHeader: function () {
      return undefined;
    },
    setHeader: function () {
      sets += 1;
    }
  };
  ResponseHandler.prepare({}, quiet);
  t.equal(sets, 0, 'prepare with no contributor does not set a header');
  const res = {
    headersSent: false,
    wrote: 0,
    headers: {},
    getHeader: function (name) {
      return this.headers[String(name).toLowerCase()];
    },
    setHeader: function (name, value) {
      this.headers[String(name).toLowerCase()] = value;
    },
    writeHead: function () {
      this.wrote += 1;
    }
  };
  let calls = 0;
  useHeader('count', function (req, set) {
    calls += 1;
    set('X-Count', '1');
  });
  ResponseHandler.bind({}, res);
  ResponseHandler.bind({}, res);
  res.writeHead();
  res.writeHead();
  t.equal(calls, 1, 'prepare runs once, and a second bind does nothing');
  t.equal(res.headers['x-count'], '1',
          'the wrapped writeHead keeps the contributor header');
  t.equal(res.wrote, 2, 'the original writeHead still runs');
  let threw = false;
  const noisy = {
    headersSent: false,
    getHeader: function () {
      return undefined;
    },
    setHeader: function () {
      throw new Error('cannot set');
    }
  };
  useHeader('boom', function (req, set) {
    set('X-Boom', '1');
  });
  try {
    ResponseHandler.prepare({}, noisy);
  } catch (e) {
    log.debug("Caught in checkPrepare(): " + ((e && e.message) || e));
    threw = true;
  }
  t.equal(threw, false, 'a setHeader throw is contained');
  clearHooks();
  log.debug("Leaving checkPrepare().");
}

function offer(stage, res, builtin) {
  log.debug("Entering offer().");
  const took = ResponseHandler.offer(stage, new Error('e'), {}, res,
                                      builtin);
  log.debug("Leaving offer().");
  return took;
}

function fresh() {
  log.debug("Entering fresh().");
  log.debug("Leaving fresh().");
  return { headersSent: false, statusCode: 0, body: '' };
}

function checkErrors(t) {
  log.debug("Entering checkErrors().");
  let builtinRan = false;
  const answeredRes = fresh();
  useError('answers', function (err, req, res) {
    res.statusCode = HttpStatus.CONFLICT;
    res.body = 'plugin';
    res.headersSent = true;
    return true;
  });
  const answered = offer('route', answeredRes, function () {
    builtinRan = true;
    return true;
  });
  t.check(answered === true && builtinRan === false &&
          answeredRes.statusCode === HttpStatus.CONFLICT &&
          answeredRes.body === 'plugin',
          'a before handler that answers skips the built-in',
          JSON.stringify(answeredRes));
  clearHooks();

  const declinedRes = fresh();
  useError('declines', function () {
    return false;
  });
  const declined = offer('route', declinedRes, function (err, req, res) {
    res.statusCode = HttpStatus.OK;
    res.body = 'builtin';
    res.headersSent = true;
    return true;
  });
  t.check(declined === true && declinedRes.body === 'builtin' &&
          declinedRes.statusCode === HttpStatus.OK,
          'a before handler that declines leaves the built-in answer',
          JSON.stringify(declinedRes));
  clearHooks();

  const thrownRes = fresh();
  useError('throws', function () {
    throw new Error('plug');
  });
  const thrown = offer('route', thrownRes, function (err, req, res) {
    res.body = 'builtin';
    res.headersSent = true;
    return true;
  });
  t.check(thrown === true && thrownRes.body === 'builtin',
          'a before handler that throws still reaches the built-in',
          thrownRes.body);
  clearHooks();

  let afterWrite = false;
  const partialRes = fresh();
  useError('throws-sent', function (err, req, res) {
    res.headersSent = true;
    res.body = 'partial';
    throw new Error('after');
  });
  const partial = offer('route', partialRes, function () {
    afterWrite = true;
    return true;
  });
  t.check(partial === true && afterWrite === false &&
          partialRes.body === 'partial',
          'a handler that already started writing is the answer',
          partialRes.body);
  clearHooks();

  const order = [];
  const afterRes = fresh();
  useError('before-no', function () {
    order.push('before');
    return false;
  });
  useError('after-yes', function (err, req, res) {
    order.push('after');
    res.body = 'after';
    res.headersSent = true;
    return true;
  }, { place: 'after' });
  const after = offer('route', afterRes, function () {
    order.push('builtin');
    return false;
  });
  t.check(after === true && afterRes.body === 'after' &&
          order.join(',') === 'before,builtin,after',
          'an after handler runs when the built-in declines',
          order.join(','));
  clearHooks();

  let parserRan = false;
  useError('parser-only', function () {
    parserRan = true;
    return true;
  }, { stage: 'parser' });
  const skipped = offer('route', fresh(), function () {
    return false;
  });
  const ranOnRoute = parserRan;
  const seen = offer('parser', fresh(), function () {
    return false;
  });
  t.check(skipped === false && ranOnRoute === false,
          'a parser handler does not run for a route error',
          String(ranOnRoute));
  t.check(seen === true && parserRan === true,
          'the same handler does run for a parser error',
          String(parserRan));
  clearHooks();

  let which = '';
  useError('repl', function () {
    which = 'one';
    return true;
  });
  useError('repl', function () {
    which = 'two';
    return true;
  });
  offer('route', fresh(), function () {
    return false;
  });
  t.equal(which, 'two',
          'a second registration of the same name replaces the first');
  clearHooks();

  let bad = false;
  ResponseHandler.registerErrorHandler('9bad', function () {
    bad = true;
    return true;
  });
  ResponseHandler.registerHeader('', function () {
    bad = true;
  });
  const ignored = offer('parser', fresh(), function () {
    return false;
  });
  t.check(ignored === false && bad === false,
          'a name that is not a token is not registered',
          String(bad));

  let escaped = '';
  try {
    offer('route', fresh(), function () {
      throw new Error('builtin-threw');
    });
  } catch (e) {
    log.debug("Caught in checkErrors(): " + ((e && e.message) || e));
    escaped = (e && e.message) || '';
  }
  t.equal(escaped, 'builtin-threw',
          'a built-in that throws still throws');

  const started = fresh();
  const wrote = offer('route', started, function (err, req, res) {
    res.headersSent = true;
    res.body = 'started';
  });
  t.check(wrote === true && started.body === 'started',
          'a built-in that started writing counts as having answered',
          started.body);
  log.debug("Leaving checkErrors().");
}

function checkSources(t) {
  log.debug("Entering checkSources().");
  const appSrc = read('common/app.js');
  const firstUse = appSrc.indexOf('app.use(');
  const firstMiddleware = 'app.use(enterRealm)';
  const realmAt = appSrc.indexOf('function enterRealm(');
  const bindAt = appSrc.indexOf('ResponseHandler.bind(req, res)', realmAt);
  const early = appSrc.indexOf(
    "res.setHeader('X-Content-Type-Options'", realmAt);
  const headAt = appSrc.indexOf('log.debug("Entering writeHead().");');
  const prepAt = appSrc.indexOf('ResponseHandler.prepare(req, res)', headAt);
  const frameAt = appSrc.indexOf('frame-ancestors', headAt);
  t.check(appSrc.slice(firstUse, firstUse + firstMiddleware.length) ===
          firstMiddleware,
          'enterRealm is the first middleware',
          appSrc.slice(firstUse, firstUse + 40));
  t.check(realmAt >= 0 && bindAt > realmAt && bindAt < early,
          'enterRealm binds the handler before its early headers',
          JSON.stringify({ realmAt: realmAt, bindAt: bindAt, early: early }));
  t.check(headAt >= 0 && prepAt > headAt && prepAt < frameAt,
          'the security flush prepares headers before its own checks',
          JSON.stringify({ headAt: headAt, prepAt: prepAt,
                           frameAt: frameAt }));
  t.check(appSrc.indexOf("ResponseHandler.offer('parser'") >= 0 &&
          appSrc.indexOf("'STS-HTTP-0004'") >= 0,
          'the body-parser refusal offers the parser stage and keeps ' +
          'its audit code');

  const models = read('common/response_models.ts');
  t.check(models.indexOf("ResponseHandler.offer('route'") >= 0 &&
          models.indexOf('STS-API-0140') >= 0,
          'a published-API exception offers the route stage and keeps ' +
          'STS-API-0140');

  const dbg = read('debugger/debugger_server.ts');
  const settled = dbg.indexOf('function settledCertificate');
  const dbgBind = dbg.indexOf('ResponseHandler.bind(req, res)', settled);
  const settledReq = dbg.indexOf('settledRequest(req)', settled);
  t.check(settled >= 0 && dbgBind > settled && dbgBind < settledReq,
          'the debugger binds on its first middleware',
          JSON.stringify({ settled: settled, dbgBind: dbgBind }));

  const connect = read('common/connect_refusal.ts');
  const connectPrep = connect.indexOf('ResponseHandler.prepare(');
  const notImpl = connect.indexOf('writeHead(HttpStatus.NOT_IMPLEMENTED');
  const connectExtra = connect.indexOf('ResponseHandler.extraLines(');
  const closeLine = connect.indexOf("'Connection: close\\r\\n\\r\\n'");
  t.check(connectPrep >= 0 && connectPrep < notImpl &&
          connectExtra > notImpl && connectExtra < closeLine,
          'a CONNECT prepares an HTTP/2 answer and splices raw lines',
          JSON.stringify({ connectPrep: connectPrep, notImpl: notImpl,
                           connectExtra: connectExtra }));

  const parser = read('common/parser_refusal.ts');
  const parserOffer = parser.indexOf("ResponseHandler.offer('parser'");
  const parserExtra = parser.indexOf('ResponseHandler.extraLines(',
                                      parserOffer);
  const destroy = parser.indexOf('socket.destroySoon()', parserOffer);
  t.check(parserOffer >= 0 && parserExtra > parserOffer &&
          destroy > parserExtra,
          'a parser refusal offers the parser stage, then closes',
          JSON.stringify({ parserOffer: parserOffer, destroy: destroy }));

  const worker = read('common/request_worker.ts');
  const dir = worker.indexOf('static directoryUnavailable');
  const tooLate = worker.indexOf('headersSent', dir);
  const workerOffer = worker.indexOf("ResponseHandler.offer('route'", dir);
  t.check(dir >= 0 && tooLate > dir && workerOffer > tooLate,
          'the directory refusal offers the route stage unless the ' +
          'headers have gone',
          JSON.stringify({ dir: dir, tooLate: tooLate,
                           workerOffer: workerOffer }));

  const pki = read('pki/pki_service.ts');
  const rev = pki.indexOf('revocationOnly(req, res)');
  const pkiBind = pki.indexOf('ResponseHandler.bind(req, res)', rev);
  const pathAt = pki.indexOf('const path = String(req.url', rev);
  t.check(rev >= 0 && pkiBind > rev && pkiBind < pathAt,
          'the revocation listener binds before it can answer',
          JSON.stringify({ rev: rev, pkiBind: pkiBind, pathAt: pathAt }));

  const cell = read('common/cell_channel.ts');
  const handleAt = cell.indexOf('private handle(');
  const cellBind = cell.indexOf('ResponseHandler.bind(req, res)', handleAt);
  const peerAt = cell.indexOf('this.peerCellOf(', handleAt);
  t.check(handleAt >= 0 && cellBind > handleAt && cellBind < peerAt,
          'the inter-cell listener binds before it can refuse',
          JSON.stringify({ handleAt: handleAt, cellBind: cellBind }));

  const stack = read('common/protocol_stack.ts');
  t.check(stack.indexOf('response_handler') < 0,
          'the composition root does not register the handler');
  log.debug("Leaving checkSources().");
}

async function run(t) {
  log.debug("Entering run().");
  clearHooks();
  try {
    t.equal(ResponseHandler.extraLines({}), '',
            'the handler starts with no header contributor');
    await checkWire(t);
    checkLines(t);
    checkPrepare(t);
    checkErrors(t);
    checkSources(t);
  } finally {
    clearHooks();
    log.debug("Leaving run().");
  }
}

module.exports = {
  name: 'response_handler',
  describe: 'every response leaves through one handler, and a plug-in ' +
    'can add a header or an error handler',
  run: run
};
