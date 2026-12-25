// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/lost_connection_reads.js
//
// ---------------------------------------------------------------------------
// A STATIC PAGE WHOSE CONNECTION GOES AWAY WHILE IT IS BEING DRAWN.
//
// A browser ends an HTTP/2 connection by itself (Chrome does, once, when its
// certificate verifier is updated), and a balancer or this service may. The
// console then kept the shell's "Signing in…" for ever: the read that was
// lost rejected, and nobody waited for that rejection
// (`sts_admin_console`, mode cluster, 2026-12-24).
//
// The runtimes are driven in process over node's own `fetch` against a real
// socket, which this test cuts — before an answer, or in the middle of one.
// What is held, for the console, the portal, the reports application and a
// page for nobody:
//
//   1. a read whose connection is cut is sent once more, with a DPoP proof
//      of its own, and the page is drawn;
//   2. a read that is cut every time is sent twice and no more, and the page
//      says it could not be drawn;
//   3. an answer cut in the middle is the same;
//   4. an answer that stops part-way, or never begins, is given up after the
//      limit, is NOT asked for again by itself, and the page names it and
//      offers the address again;
//   5. an answer that is slow and still arriving is waited for;
//   6. a write that is cut is sent ONCE: it may have been carried out;
//   7. the console says it is loading once the sign-in is done.
// ---------------------------------------------------------------------------

const http = require('http');
const HttpStatus = require('../common/http_status');
const ConsoleRuntime = require('../admin-ui/web_runtime');
const PortalRuntime = require('../portal/web_portal_runtime');
const ReportRuntime = require('../report/web_report_pages');
const WebSurface = require('../common/web_surface');
const WebMessages = require('../common/web_messages');
const i18n = require('../common/i18n');

const log = require('bunyan').createLogger({
  name: 'lost_connection_reads',
  level: process.env.LOG_LEVEL || 'info' });

const WAITING = 'Signing in…';
const DRAWN = 'THE PAGE IS DRAWN';
// What the page is told to wait for, in place of `WebRead.SILENCE_MS`.
const SILENCE_MS = 400;
// How long a page may take over one opening.
const BOUND_MS = 30000;

/**
 * A server that answers JSON, and cuts the connection where it is told to.
 *
 * @returns a promise of `{ origin, seen, answers, cut, close }`: `cut` is
 *   `{ path, times, half, stop, slow }`, `seen` every request in order
 */
async function cuttingServer() {
  log.debug("Entering cuttingServer().");
  const it = { origin: '', seen: [], answers: {}, cut: null, close: null,
               asked: null };
  const server = http.createServer(function (req, res) {
    const path = String(req.url).split('?')[0];
    it.seen.push({ method: req.method, path: path,
                   proof: String(req.headers.dpop || '') });
    if (it.asked) {
      it.asked();
    }
    const cut = it.cut;
    if (cut && cut.path === path && cut.times > 0) {
      cut.times -= 1;
      if (cut.stop) {
        // The headers and some of the body, or nothing at all; the
        // connection stays.
        if (cut.stop === 'body') {
          res.writeHead(HttpStatus.OK, { 'Content-Type': 'application/json' });
          res.write('{"half":');
        }
        return;
      }
      if (cut.slow) {
        res.writeHead(HttpStatus.OK, { 'Content-Type': 'application/json' });
        const pieces = JSON.stringify(it.answers[path]).split('');
        const more = function () {
          if (pieces.length) {
            res.write(pieces.shift());
            setTimeout(more, SILENCE_MS / 4);
          } else {
            res.end();
          }
        };
        more();
        return;
      }
      if (cut.half) {
        res.writeHead(HttpStatus.OK, { 'Content-Type': 'application/json' });
        res.write('{"half":', function () {
          req.socket.destroy();
        });
        return;
      }
      req.socket.destroy();
      return;
    }
    const json = it.answers[path];
    res.writeHead(json ? HttpStatus.OK : HttpStatus.NOT_FOUND,
                  { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(json || {}));
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  it.origin = 'http://127.0.0.1:' + server.address().port;
  it.close = function () {
    server.closeAllConnections();
    return new Promise(function (resolve) { server.close(resolve); });
  };
  log.debug("Leaving cuttingServer().");
  return it;
}

/**
 * The browser's objects for one tab, over node's own `fetch`.
 *
 * @param origin - the server
 * @param pathname - where the tab is
 * @returns the environment; `document.body` starts as the shell's
 */
function browserAt(origin, pathname) {
  log.debug("Entering browserAt().");
  const store = {};
  const body = { innerHTML: WAITING };
  const location = { origin: origin, pathname: pathname, search: '',
                     hash: '', href: origin + pathname,
                     assign: function () {} };
  log.debug("Leaving browserAt().");
  return {
    fetch: fetch, readSilenceMs: SILENCE_MS, crypto: globalThis.crypto, location: location,
    navigator: { languages: ['en'] },
    history: { replaceState: function () {}, pushState: function () {} },
    sessionStorage: {
      getItem: function (k) { return k in store ? store[k] : null; },
      setItem: function (k, v) { store[k] = String(v); },
      removeItem: function (k) { delete store[k]; }
    },
    document: {
      title: '', body: body,
      documentElement: { getAttribute: function () { return null; },
                         setAttribute: function () {} },
      getElementById: function () { return body; },
      querySelector: function (what) {
        return what === 'p.lede' && body.innerHTML === WAITING
          ? { set textContent(text) { body.innerHTML = text; } } : null;
      },
      querySelectorAll: function () { return []; },
      addEventListener: function () {}
    }
  };
}

/**
 * Opens a page and answers how it ended.
 *
 * @param runtime - the runtime
 * @returns the text on the page
 */
async function opened(runtime) {
  log.debug("Entering opened().");
  let timer = null;
  // A page that never ends its reads is a failure to report and not one to
  // wait for: what it shows by then is what is asserted.
  const bound = new Promise(function (resolve) {
    timer = setTimeout(resolve, BOUND_MS);
  });
  await Promise.race([runtime.start().catch(function (e) {
    // The browser's console names it; the page is what is asserted.
    log.debug("Caught in opened(): " + ((e && e.message) || e));
  }), bound]);
  clearTimeout(timer);
  log.debug("Leaving opened().");
  return runtime.env.document.body.innerHTML;
}

/**
 * A runtime that holds a token and draws a mark in place of its page, so the
 * reads are the test's subject and no renderer is.
 *
 * @param Runtime - the runtime's class
 * @param server - the server
 * @param path - the page
 * @returns the runtime
 */
function signedIn(Runtime, server, path) {
  log.debug("Entering signedIn().");
  const runtime = new Runtime(browserAt(server.origin, path));
  runtime.accessToken = 'a-token';
  runtime.expiresAt = Date.now() + 600000;
  runtime.startAnnouncements = function () {};
  const drawn = function () {
    runtime.env.document.body.innerHTML = DRAWN;
  };
  runtime.drawView = drawn;
  runtime.drawCatalog = async function () {
    // The reports application reads and draws in one method; the read is
    // its own `call()`.
    const answer = await runtime.call('GET', '/report-api/sources');
    if (answer && answer.json) {
      drawn();
    }
  };
  log.debug("Leaving signedIn().");
  return runtime;
}

/**
 * The requests of one path, in order.
 *
 * @param server - the server
 * @param path - the path
 * @returns them
 */
function sentTo(server, path) {
  log.debug("Entering sentTo().");
  log.debug("Leaving sentTo().");
  return server.seen.filter(function (one) {
    return one.path === path;
  });
}

/**
 * Cuts one read of a surface in each way, and holds what the page shows.
 *
 * @param t - the runner's checks
 * @param server - the server
 * @param name - the surface, for the messages
 * @param path - the read that is cut
 * @param make - makes a runtime at its page
 * @param proofs - whether the read carries a DPoP proof
 * @returns nothing
 */
async function heldFor(t, server, name, path, make, proofs) {
  log.debug("Entering heldFor(). " + name + ' ' + path);
  server.seen.length = 0;
  server.cut = { path: path, times: 1 };
  const once = await opened(make());
  const two = sentTo(server, path);
  t.check(once === DRAWN && two.length === 2 &&
          (!proofs || (!!two[0].proof && !!two[1].proof &&
                       two[0].proof !== two[1].proof)),
          '1. ' + name + ': ' + path + ' cut once is sent again' +
          (proofs ? ' with a proof of its own' : '') +
          ', and the page is drawn',
          two.length + ' ' + once.slice(0, 200));

  server.seen.length = 0;
  server.cut = { path: path, times: 1000 };
  const never = await opened(make());
  t.check(never.indexOf(WAITING) < 0 && never !== DRAWN &&
          never.indexOf('The connection was lost while ' + path) >= 0 &&
          />Try again</.test(never) && sentTo(server, path).length === 2,
          '2. ' + name + ': ' + path + ' cut every time is sent twice, and ' +
          'the page says it could not be drawn',
          sentTo(server, path).length + ' ' + never.slice(0, 200));

  server.seen.length = 0;
  server.cut = { path: path, times: 1, half: true };
  const half = await opened(make());
  t.check(half === DRAWN && sentTo(server, path).length === 2,
          '3. ' + name + ': ' + path + ' cut in the middle is sent again',
          sentTo(server, path).length + ' ' + half.slice(0, 200));

  for (const stop of ['body', 'all']) {
    server.seen.length = 0;
    server.cut = { path: path, times: 1000, stop: stop };
    const stopped = await opened(make());
    t.check(stopped.indexOf('No answer arrived from ' + path) >= 0 &&
            />Try again</.test(stopped) && sentTo(server, path).length === 1,
            '4. ' + name + ': ' + path + (stop === 'body'
              ? ' stopping part-way' : ' never answered') + ' is given up, ' +
            'and the page names it and offers another try',
            sentTo(server, path).length + ' ' + stopped.slice(0, 200));
  }

  server.seen.length = 0;
  server.cut = { path: path, times: 1, slow: true };
  const slow = await opened(make());
  t.check(slow === DRAWN && sentTo(server, path).length === 1,
          '5. ' + name + ': ' + path + ' arriving slowly is waited for',
          sentTo(server, path).length + ' ' + slow.slice(0, 200));
  server.cut = null;
  log.debug("Leaving heldFor().");
}

async function run(t) {
  log.debug("Entering run().");
  const server = await cuttingServer();
  server.answers = {
    '/admin-api/console': { gate: { session: true, username: 'alice' },
                            sections: [], navLabels: {} },
    '/admin-api/me': { holds: [] },
    '/admin-api/console/operations': { operations: [] },
    '/admin-api/account-api': { paths: {} },
    '/account-api/me': { user: { username: 'alice' } },
    '/account-api/overview': { ok: true },
    '/report-api/sources': { sources: [] },
    '/thing-api/view': { ok: true, view: { state: 'x' } }
  };
  try {
    const consoleAt = function () {
      return signedIn(ConsoleRuntime, server, '/admin/account-api');
    };
    const reads = ['/admin-api/console', '/admin-api/console/operations',
                   '/admin-api/account-api'];
    for (const path of reads) {
      await heldFor(t, server, 'the console', path, consoleAt, true);
    }
    await heldFor(t, server, 'the portal', '/account-api/me', function () {
      return signedIn(PortalRuntime, server, '/portal');
    }, true);
    await heldFor(t, server, 'reports', '/report-api/sources', function () {
      return signedIn(ReportRuntime, server, '/report');
    }, true);
    await heldFor(t, server, 'a page for nobody', '/thing-api/view',
      function () {
        const runtime = new WebSurface(browserAt(server.origin, '/thing'), {
          base: '/thing', api: '', namespaces: [],
          pages: [{ path: '/thing',
                                    operation: '/thing-api/view' }] });
        runtime.drawView = function () {
          runtime.env.document.body.innerHTML = DRAWN;
        };
        return runtime;
      }, false);

    // --- 7. what the console says while it reads ---
    const page = consoleAt();
    const words = [];
    server.asked = function () {
      words.push(page.env.document.body.innerHTML);
    };
    const shown = await opened(page);
    server.asked = null;
    t.check(shown === DRAWN && words.length > 0 && words.every(function (w) {
      return w === 'Loading…';
    }), '7. the console says it is loading while it reads, and not that ' +
        'somebody is signing in', JSON.stringify(words));

    // --- 6. a write is never sent twice by itself ---
    const writes = [[ConsoleRuntime, '/admin', '/admin-api/users'],
                    [PortalRuntime, '/portal', '/account-api/profile'],
                    [ReportRuntime, '/report', '/report-api/jobs']];
    for (const [Runtime, page, path] of writes) {
      server.seen.length = 0;
      server.cut = { path: path, times: 1000 };
      let failed = false;
      const runtime = signedIn(Runtime, server, page);
      await (runtime.apiJson || runtime.call)
        .call(runtime, 'POST', path, { a: 1 }).catch(function (e) {
          log.debug("Caught in run(): " + ((e && e.message) || e));
          failed = true;
        });
      t.check(failed && sentTo(server, path).length === 1,
              '6. a write to ' + path + ' whose connection is cut is sent ' +
              'once, and its caller is told',
              failed + ' ' + sentTo(server, path).length);
    }
  } finally {
    await server.close();
    // A surface's translator is the process's default once it loads, and
    // here it has no catalogs: put back node's own (`multi_account_tabs.js`).
    WebMessages.WebTranslator.setDefault(function () {
      return i18n.translator(['en']);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'lost connection reads',
  describe: 'a static page whose connection is cut while it is being drawn ' +
            'reads again, or says that it could not be drawn',
  run: run
};
