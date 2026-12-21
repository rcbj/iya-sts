// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: parser_refusal.js
//
// ===========================================================================
// A REQUEST THE PARSER REFUSES KEEPS ITS ANSWER (#1500).
//
// Node destroyed the socket after writing its 431, so a client still sending
// an oversized request line got a reset in place of the answer. Over a real
// socket, with the request written in pieces so that plenty is still to come
// when the parser gives up: the 431 arrives every time, and nothing is reset.
//
// HTTP/2 (ASVS 5.0.0 4.2.4): a raw HEADERS frame whose value contains CR,
// LF or NUL is answered, and the handler never sees that field. Node
// 24.22.1's nghttp2 drops it (`OnInvalidHeader` returns 0). The bytes are
// written with net.connect, because http2.connect cannot send them.
// ===========================================================================

delete process.env.CONFIG_FILE;

const http = require('http');
const http2 = require('http2');
const net = require('net');
const ParserRefusal = require('../common/parser_refusal');

const log = require('bunyan').createLogger({ name: 'parser_refusal',
  level: process.env.LOG_LEVEL || 'info' });

const ATTEMPTS = 25;

function send(port, text) {
  log.debug("Entering send().");
  log.debug("Leaving send().");
  return new Promise(function (resolve) {
    let got = '';
    let error = '';
    const socket = net.connect(port, '127.0.0.1', function () {
      socket.write(text.slice(0, 32000));
      setImmediate(function () {
        socket.write(text.slice(32000), function () {
          socket.end();
        });
      });
    });
    socket.on('data', function (d) {
      got += d;
    });
    socket.on('error', function (e) {
      error = e.code;
    });
    socket.on('close', function () {
      resolve({ line: got.split('\r\n')[0], error: error });
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const server = http.createServer(function (req, res) {
    res.end('ok');
  });
  ParserRefusal.install(server, 'the test listener');
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  try {
    const big = 'GET /x?a=' + 'a'.repeat(200000) +
                ' HTTP/1.1\r\nHost: h\r\n\r\n';
    const seen = {};
    for (let i = 0; i < ATTEMPTS; i++) {
      const one = await send(port, big);
      const key = one.line + '|' + one.error;
      seen[key] = (seen[key] || 0) + 1;
    }
    t.check(seen['HTTP/1.1 431 Request Header Fields Too Large|'] === ATTEMPTS,
            'an oversized request is answered 431 every time, with no reset',
            JSON.stringify(seen));
    const bad = await send(port, 'NOT HTTP AT ALL\r\n\r\n' + 'x'.repeat(40000));
    t.equal(bad.line, 'HTTP/1.1 400 Bad Request', 'malformed HTTP is a 400');
    const good = await send(port, 'GET / HTTP/1.1\r\nHost: h\r\n' +
                            'Connection: close\r\n\r\n');
    t.equal(good.line, 'HTTP/1.1 200 OK', 'and a good request is untouched');
  } finally {
    server.close();
  }
  await h2Headers(t);
  log.debug("Leaving run().");
}

/**
 * Tells whether a recorded header object still carries the probe or a
 * control character.
 *
 * @param {object} value - what the server saw
 * @param {number} depth - how far the walk has gone
 * @returns {boolean} true when the probe or a control character is present
 */
function containsProbe(value, depth) {
  log.debug("Entering containsProbe().");
  if (depth > 6 || value === null || value === undefined) {
    log.debug("Leaving containsProbe(). Shallow.");
    return false;
  }
  if (typeof value === 'string') {
    const bad = /[\r\n\u0000]/.test(value) || /x-probe/i.test(value);
    log.debug("Leaving containsProbe(). " + bad);
    return bad;
  }
  if (Array.isArray(value)) {
    const bad = value.some(function (one) {
      return containsProbe(one, depth + 1);
    });
    log.debug("Leaving containsProbe(). Array " + bad);
    return bad;
  }
  if (typeof value === 'object') {
    const bad = Object.keys(value).some(function (key) {
      return containsProbe(key, depth + 1) ||
             containsProbe(value[key], depth + 1);
    });
    log.debug("Leaving containsProbe(). Object " + bad);
    return bad;
  }
  log.debug("Leaving containsProbe(). Other.");
  return false;
}

/**
 * One HEADERS block: RFC 7541 C.2.1's request, then `x-probe`.
 *
 * A request with no `:authority` is a protocol error, so the extra field
 * is never considered. The `0x00` byte is "literal, new name, without
 * indexing"; the next byte is the name's own length (section 6.2.2).
 *
 * @param {Buffer} valueBytes - the field value, shorter than 127 bytes
 * @returns {Buffer} the header block
 */
function headerBlock(valueBytes) {
  log.debug("Entering headerBlock().");
  const base = Buffer.from(
    '828684410f7777772e6578616d706c652e636f6d', 'hex');
  const name = Buffer.from('x-probe');
  const block = Buffer.concat([
    base,
    Buffer.from([0x00, name.length]),
    name,
    Buffer.from([valueBytes.length]),
    valueBytes
  ]);
  log.debug("Leaving headerBlock().");
  return block;
}

/**
 * Writes one HTTP/2 connection: the preface, an empty SETTINGS, and one
 * HEADERS frame whose x-probe value is the bytes given.
 *
 * @param {Buffer} valueBytes - the field value, which may contain controls
 * @returns {Promise<{ body: Buffer, answered: object[] }>} what came back
 */
function h2Once(valueBytes) {
  log.debug("Entering h2Once().");
  log.debug("Leaving h2Once().");
  return new Promise(function (resolve) {
    const answered = [];
    const server = http2.createServer();
    server.on('request', function (req, res) {
      answered.push({ headers: req.headers, raw: req.rawHeaders });
      res.end('ok');
    });
    server.on('stream', function (stream, headers, flags, rawHeaders) {
      answered.push({ headers: headers, raw: rawHeaders });
    });
    server.listen(0, '127.0.0.1', function () {
      const port = server.address().port;
      let got = Buffer.alloc(0);
      const socket = net.connect(port, '127.0.0.1', function () {
        const block = headerBlock(valueBytes);
        const frame = Buffer.alloc(9 + block.length);
        frame[0] = (block.length >> 16) & 0xff;
        frame.writeUInt16BE(block.length & 0xffff, 1);
        frame[3] = 0x01;
        frame[4] = 0x05;
        frame.writeUInt32BE(1, 5);
        block.copy(frame, 9);
        const settings = Buffer.from([0, 0, 0, 4, 0, 0, 0, 0, 0]);
        socket.write(Buffer.concat([
          Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),
          settings,
          frame
        ]));
      });
      socket.on('data', function (d) {
        got = Buffer.concat([got, d]);
      });
      socket.on('error', function (e) {
        log.debug("Caught in h2Once(): " + ((e && e.message) || e));
      });
      socket.setTimeout(1500, function () {
        socket.destroy();
      });
      socket.on('close', function () {
        server.close(function () {
          resolve({ body: got, answered: answered });
        });
      });
    });
  });
}

/**
 * Checks the HTTP/2 parser's ceiling on CR, LF and NUL in a field.
 *
 * @param {object} t - the runner's checker
 * @returns {Promise<void>}
 */
async function h2Headers(t) {
  log.debug("Entering h2Headers().");
  const clean = await h2Once(Buffer.from('abc'));
  t.check(clean.body.includes(Buffer.from('ok')) &&
          clean.answered.some(function (one) {
            return containsProbe(one, 0);
          }),
          'a clean HTTP/2 field is delivered',
          JSON.stringify(clean.answered));
  const broken = await h2Once(Buffer.from('a\r\nb\n\r\nc'));
  const nul = await h2Once(Buffer.from('a\u0000b'));
  t.check(broken.body.includes(Buffer.from('ok')) &&
          broken.answered.length > 0 &&
          !broken.answered.some(function (one) {
            return containsProbe(one, 0);
          }),
          'an HTTP/2 field value with CR and LF is not delivered',
          JSON.stringify(broken.answered));
  t.check(nul.body.includes(Buffer.from('ok')) &&
          nul.answered.length > 0 &&
          !nul.answered.some(function (one) {
            return containsProbe(one, 0);
          }),
          'an HTTP/2 field value with NUL is not delivered',
          JSON.stringify(nul.answered));
  log.debug("Leaving h2Headers().");
}

module.exports = {
  name: 'parser_refusal',
  describe: 'a request the HTTP parser refuses still gets its answer',
  run: run
};
