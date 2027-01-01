// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gateway_tools.js
//
// ---------------------------------------------------------------------------
// THE TOOLS BEHIND A REAL MCP GATEWAY (#3028, section 19): MCP servers over
// streamable HTTP, in the job's own process, that a gateway container calls.
//
// `POST /<server>/mcp` is one MCP server. Each server is a protected resource
// of its own, with an audience of its own. Every message is held to a bearer
// token this realm issued FOR THAT SERVER, and the check is the realm's
// introspection, asked again on every message: a token that was revoked, or
// whose delegation or session ended, stops the next call whatever the
// gateway remembers.
//
// EVERYTHING THAT ARRIVES IS KEPT: the headers whole and the body, accepted
// or not, so a job can hold that no token but the exchanged one came.
//
// `decide`, when a job gives one, is asked about each tool: for `tools/list`
// once a tool, and for `tools/call` once. It is the enforcement point for a
// gateway that cannot ask a policy decision point itself.
//
// `once` on a tool is one payment. The first permitted call runs. A later
// call that repeats the token's own id, the approved transaction, or the
// bearer is refused and is not counted in `ran`. The other tools omit it.
//
// Plain HTTP, on the stack's private bridge: what is under test is the
// credential. Not a job.
// ---------------------------------------------------------------------------

const http = require('http');
const HttpStatus = require('../../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_gateway_tools',
  level: process.env.LOG_LEVEL || 'info' });

const RPC = { METHOD: -32601, PARAMS: -32602, REFUSED: -32001 };
const PROTOCOL = '2025-06-18';
const METADATA = '/.well-known/oauth-protected-resource/';
const LARGEST = 1024 * 1024;

// The name a container of the stack reaches this process by.
function here() {
  log.debug('Entering here().');
  log.debug('Leaving here().');
  return process.env.AGENT_GATEWAY_CALLBACK_HOST || 'tests';
}

function body(req) {
  log.debug('Entering body().');
  log.debug('Leaving body().');
  return new Promise(function (resolve, reject) {
    let text = '';
    req.on('data', function (chunk) {
      text += chunk;
      if (text.length > LARGEST) {
        req.destroy();
        reject(new Error('a request of more than ' + LARGEST + ' bytes'));
      }
    });
    req.on('end', function () {
      resolve(text);
    });
    req.on('error', reject);
  });
}

function parsed(text) {
  log.debug('Entering parsed().');
  try {
    log.debug('Leaving parsed().');
    return JSON.parse(text);
  } catch (e) {
    log.debug('Caught in parsed(): ' + ((e && e.message) || e));
    // Not JSON. The caller answers for it.
    log.debug('Leaving parsed(). Not JSON.');
    return null;
  }
}

/**
 * Starts the listener. It serves nothing until `serve()`, because a server's
 * audience can be the address this answers.
 *
 * @returns {Promise<object>} `{ url(name), serve(options), unreachable(is),
 *   elsewhere(issuer), seen, ran, close }`; `unreachable(true)` is a realm
 *   these servers cannot ask, which they must answer by doing nothing
 */
async function start() {
  log.debug('Entering start().');
  const seen = [];
  const ran = [];
  const done = {};
  const servers = {};
  let options = {};
  let origin = '';
  let away = false;
  let issuer = '';

  // What the realm says of a token, or a throw where it cannot be asked.
  function ask(value) {
    log.debug('Entering ask().');
    if (away) {
      log.debug('Leaving ask(). Out of reach.');
      return Promise.reject(new Error('the realm is out of reach'));
    }
    log.debug('Leaving ask().');
    return options.introspect(value);
  }

  /**
   * What is served from now on.
   *
   * @param {object} asked - `servers`: `[{ name, audience, scopes, tools }]`,
   *   a tool being `{ name, operation }`; `issuer`, the realm;
   *   `introspect(token)`; and optionally
   *   `decide(kind, server, tool, claims)`, where `kind` is 'list' or
   *   'call', answering a boolean
   */
  function serve(asked) {
    log.debug('Entering serve().');
    options = asked;
    asked.servers.forEach(function (one) {
      servers[one.name] = one;
    });
    log.debug('Leaving serve().');
  }

  function urlOf(name) {
    log.debug('Entering urlOf().');
    log.debug('Leaving urlOf().');
    return origin + '/' + name + '/mcp';
  }

  // What the realm says of the bearer: `{ claims }` or `{ why }`.
  async function bearer(req, server) {
    log.debug('Entering bearer().');
    const found = /^Bearer (\S+)$/i.exec(req.headers.authorization || '');
    if (!found) {
      log.debug('Leaving bearer(). None.');
      return { why: 'no-token' };
    }
    let claims;
    try {
      claims = await ask(found[1]);
    } catch (e) {
      log.debug('Caught in bearer(): ' + ((e && e.message) || e));
      // The realm could not be asked, so the tool does nothing.
      log.debug('Leaving bearer(). Not established.');
      return { why: 'not-established' };
    }
    let why = '';
    if (!claims || claims.active !== true) {
      why = 'not-active';
    } else if (claims.iss !== options.issuer) {
      why = 'another-issuer';
    } else if ([].concat(claims.aud).join(' ') !== server.audience) {
      why = 'another-audience';
    }
    log.debug('Leaving bearer(). ' + why);
    return why ? { why: why } : { claims: claims, token: found[1] };
  }

  // Whether this payment was already made. A new token that carries none of
  // the first token's id, its transaction or its bearer is a second payment,
  // and the job is what shows that.
  function spent(server, tool, claims, token) {
    log.debug('Entering spent(). ' + tool.name);
    const detail = [].concat(claims.authorization_details || [])[0] || {};
    const keys = [claims.jti, detail.transaction_id, token].filter(
      function (part) {
        return typeof part === 'string' && part !== '';
      }).map(function (part) {
      return server.name + '\n' + tool.name + '\n' + part;
    });
    const again = keys.some(function (key) {
      return done[key] === true;
    });
    if (!again) {
      keys.forEach(function (key) {
        done[key] = true;
      });
    }
    log.debug('Leaving spent(). ' + again);
    return again;
  }

  async function allowed(kind, server, tool, claims) {
    log.debug('Entering allowed(). ' + kind);
    const yes = !options.decide ||
      await options.decide(kind, server, tool, claims) === true;
    log.debug('Leaving allowed(). ' + yes);
    return yes;
  }

  async function answer(message, server, claims, token) {
    log.debug('Entering answer(). ' + message.method);
    const params = message.params || {};
    if (message.method === 'initialize') {
      log.debug('Leaving answer().');
      return { result: { protocolVersion: params.protocolVersion || PROTOCOL,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'agw-' + server.name, version: '1.0.0' } } };
    }
    if (message.method === 'ping') {
      log.debug('Leaving answer().');
      return { result: {} };
    }
    if (message.method === 'tools/list') {
      const shown = [];
      for (const tool of server.tools) {
        if (await allowed('list', server, tool, claims)) {
          shown.push({ name: tool.name, description: 'To ' +
            tool.operation + '.', inputSchema: { type: 'object',
            properties: { text: { type: 'string' } } } });
        }
      }
      log.debug('Leaving answer().');
      return { result: { tools: shown } };
    }
    if (message.method !== 'tools/call') {
      log.debug('Leaving answer(). No such method.');
      return { error: { code: RPC.METHOD, message: 'No such method.' } };
    }
    const tool = server.tools.filter(function (one) {
      return one.name === params.name;
    })[0];
    if (!tool) {
      log.debug('Leaving answer(). No such tool.');
      return { error: { code: RPC.PARAMS, message: 'No such tool.' } };
    }
    if (!await allowed('call', server, tool, claims)) {
      log.debug('Leaving answer(). Not permitted.');
      return { error: { code: RPC.REFUSED, message: 'Not permitted.' } };
    }
    if (tool.once && spent(server, tool, claims, token)) {
      log.debug('Leaving answer(). Already done.');
      return { error: { code: RPC.REFUSED, message: 'Already done.' } };
    }
    ran.push({ server: server.name, tool: tool.name,
               arguments: params.arguments || {}, claims: claims });
    log.debug('Leaving answer().');
    return { result: { isError: false, content: [{ type: 'text',
      text: tool.name + ' ran' }] } };
  }

  async function handle(req, res) {
    log.debug('Entering handle(). ' + req.method + ' ' + req.url);
    const url = new URL(req.url, origin);
    const send = function (status, value, headers) {
      log.debug('Entering send(). ' + status);
      res.writeHead(status, Object.assign({
        'Content-Type': 'application/json' }, headers || {}));
      res.end(value === undefined ? '' : JSON.stringify(value));
      log.debug('Leaving send().');
    };
    // RFC 9728, for a gateway that discovers the authorization server.
    const about = url.pathname.indexOf(METADATA) === 0
      ? servers[url.pathname.slice(METADATA.length).replace(/\/mcp$/, '')]
      : null;
    if (about) {
      log.debug('Leaving handle(). Metadata.');
      return send(HttpStatus.OK, { resource: about.audience,
        authorization_servers: [issuer || options.issuer],
        bearer_methods_supported: ['header'],
        scopes_supported: about.scopes || [] });
    }
    const server = servers[(/^\/([a-z]+)\/mcp$/.exec(url.pathname) || [])[1]];
    if (!server) {
      log.debug('Leaving handle(). No such server.');
      return send(HttpStatus.NOT_FOUND, { error: 'not_found' });
    }
    const text = await body(req);
    const row = { server: server.name, method: req.method, body: text,
      headers: Object.assign({}, req.headers), rpc: '', why: '' };
    seen.push(row);
    const read = await bearer(req, server);
    if (read.why) {
      row.why = read.why;
      log.debug('Leaving handle(). ' + read.why);
      return send(HttpStatus.UNAUTHORIZED, { error: 'invalid_token' }, {
        'WWW-Authenticate': 'Bearer error="invalid_token", ' +
          'resource_metadata="' + origin + METADATA + server.name +
          '/mcp"' });
    }
    row.claims = read.claims;
    if (req.method === 'DELETE') {
      log.debug('Leaving handle(). A session ended.');
      return send(HttpStatus.NO_CONTENT);
    }
    if (req.method !== 'POST') {
      log.debug('Leaving handle(). Not a method of this server.');
      return send(HttpStatus.METHOD_NOT_ALLOWED,
                  { error: 'method_not_allowed' });
    }
    const message = parsed(text);
    if (!message || typeof message.method !== 'string') {
      log.debug('Leaving handle(). Not a message.');
      return send(HttpStatus.BAD_REQUEST, { error: 'invalid_request' });
    }
    row.rpc = message.method;
    if (message.id === undefined) {
      log.debug('Leaving handle(). A notification.');
      return send(HttpStatus.ACCEPTED);
    }
    const out = await answer(message, server, read.claims, read.token);
    log.debug('Leaving handle().');
    return send(HttpStatus.OK, Object.assign({ jsonrpc: '2.0',
                                               id: message.id }, out));
  }

  const listener = http.createServer(function (req, res) {
    handle(req, res).catch(function (e) {
      log.error('Caught in a tool server: ' + ((e && e.stack) || e));
      if (!res.headersSent) {
        res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
      }
      res.end();
    });
  });
  await new Promise(function (resolve, reject) {
    listener.once('error', reject);
    listener.listen(0, '0.0.0.0', resolve);
  });
  origin = 'http://' + here() + ':' + listener.address().port;
  log.debug('Leaving start(). ' + origin);
  return { url: urlOf, serve: serve, seen: seen, ran: ran,
    unreachable: function (is) {
      away = is;
    },
    // Names another authorization server in the metadata; '' puts it back.
    elsewhere: function (value) {
      issuer = value;
    },
    close: function () {
      log.debug('Entering close().');
      listener.closeAllConnections();
      log.debug('Leaving close().');
      return new Promise(function (resolve) {
        listener.close(resolve);
      });
    } };
}

module.exports = { start: start, here: here };
