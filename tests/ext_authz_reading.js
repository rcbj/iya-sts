// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ext_authz_reading.js
//
// ===========================================================================
// WHAT A GATEWAY'S REQUEST IS, AND WHICH QUESTION (#3257).
//
// `authzen/ext_authz_request.ts` and `authzen/ext_authz_rules.ts`, alone.
//
//   1. a path two programs could read differently is refused
//   2. a header that says another request, and two that differ in case
//   3. a body that is not one whole JSON-RPC message, or can be read twice
//   4. a rule that is not one, and two that would tie
//   5. the most specific rule names the question, in any stored order
//   6. letter case is no way round a rule
//   7. the ready set for an MCP server
//   8. an approved call is the call the person was shown
// ===========================================================================

delete process.env.CONFIG_FILE;

const Request = require('../authzen/ext_authz_request');
const Rules = require('../authzen/ext_authz_rules');

const log = require('bunyan').createLogger({ name: 'ext_authz_reading',
  level: process.env.LOG_LEVEL || 'info' });

function http(over) {
  log.debug('Entering http().');
  log.debug('Leaving http().');
  return Object.assign({ method: 'POST', path: '/mcp', headers: {
    'content-type': 'application/json' } }, over || {});
}

function paths(t) {
  log.debug('Entering paths().');
  ['/', '/a', '/a/', '/a/b-c_d.e~f', '/a/caf%C3%A9', '/a/x%20y', '/a:b/@c',
    '/%22'].forEach(function (path) {
    t.equal(Request.pathProblem(path), '', '1. read: ' + path);
  });
  ['', 'a', '//a', '/a//b', '/a/../b', '/.', '/a/.', '/a/%2e%2e/b',
    '/a/%2E%2E/b', '/a%2Fb', '/a%2fb', '/a%5Cb', '/a\\b', '/a%252Fb',
    '/a;b=1', '/a%3Bb', '/a%00', '/a%0A', '/%61', '/a%', '/a%4', '/a%zz',
    '/a b', '/caf\u00e9', '/a%C3', '/a%FF', '/a%c3%a9', '/a|b',
    '/' + 'a'.repeat(4096)].forEach(function (path) {
    t.check(Request.pathProblem(path) !== '', '1. refused: ' +
      path.slice(0, 20));
  });
  log.debug('Leaving paths().');
}

function heads(t) {
  log.debug('Entering heads().');
  const why = function (over) {
    return Request.read(http(over)).why || '';
  };
  t.equal(why(), '', '2. a plain request is read');
  ['X-HTTP-Method-Override', 'x-original-url', 'X-Rewrite-Url',
    'X-Forwarded-Prefix', 'x-forwarded-uri', 'x-forwarded-method']
    .forEach(function (name) {
      t.check(why({ headers: { [name]: 'x' } }), '2. refused: ' + name);
    });
  t.check(why({ headers: { Authorization: 'a', authorization: 'b' } }),
    '2. refused: one header twice, by its case');
  ['post', '', 'PO ST'].forEach(function (method) {
    t.check(why({ method: method }), '2. refused: the method "' + method +
      '"');
  });
  t.check(why({ path: '/a#b' }) && why({ fragment: 'b' }),
    '2. refused: a fragment');
  t.check(why({ path: '/a?access_token=x' }) &&
    why({ path: '/a?b=1&%61ccess_token=x' }) &&
    why({ path: '/a', query: 'access_token=x' }),
  '2. refused: a token in the query');
  t.check(why({ path: '/a?b=1;access_token=x' }),
    '2. refused: a token in a query that is parted at ";"');
  const form = function (text, headers, over) {
    return why(Object.assign({ raw_body: Buffer.from(text),
      headers: Object.assign({ 'content-type':
        'application/x-www-form-urlencoded; charset=UTF-8' }, headers || {})
    }, over || {}));
  };
  t.equal(form('a=1&b=access_token'), '', '2. a form with no token is read');
  t.check(form('a=1&access_token=x') && form('%61ccess_token=x') &&
    form('', {}, { body: 'access_token=x' }),
  '2. refused: a token in a form');
  t.check(form('a=1', { 'x-envoy-auth-partial-body': 'true' }) &&
    form('a=1', { 'content-encoding': 'gzip' }),
  '2. refused: a form that cannot be read whole');
  t.check(Request.read(http({ path: '/a?' })).query === true &&
    Request.read(http({ path: '/a' })).query === false,
  '2. an empty query is a query');
  log.debug('Leaving heads().');
}

function bodies(t) {
  log.debug('Entering bodies().');
  const read = function (text, over, headers) {
    const raw = Buffer.isBuffer(text) ? text : Buffer.from(text);
    return Request.message(http(Object.assign({ raw_body: raw,
      size: String(raw.length) }, over || {})), Object.assign({
      'content-type': 'application/json' }, headers || {}));
  };
  const call = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":' +
    '{"name":"pay","arguments":{"a":1}}}';
  const good = read(call).message;
  t.check(good && good.method === 'tools/call' && good.tool === 'pay' &&
    good.args.a === 1, '3. one call is read', JSON.stringify(good));
  t.check(!read(call, { size: '-1' }).message &&
    !read(call, { size: '4' }).message, '3. refused: another size');
  const whole = { 'x-envoy-auth-partial-body': 'false' };
  t.check(read(call, { size: '-1' }, whole).message, '3. a whole body whose ' +
    'length the request did not say is read');
  t.check(!read(call, { size: '-1' }, { 'x-envoy-auth-partial-body':
    'true' }).message && !read(call, { size: '-1' }, Object.assign({
    'content-length': String(call.length) }, whole)).message,
  '3. refused: a part of one, and one whose length was said');
  const refused = {
    'a batch': '[' + call + ']',
    'nothing': '',
    'no JSON': '{',
    'a method twice': call.replace('"id":1', '"id":1,"method":"ping"'),
    'a method twice, by its case':
      call.replace('"id":1', '"id":1,"Method":"ping"'),
    'a method twice, by an escape':
      call.replace('"id":1', '"id":1,"\\u006dethod":"ping"'),
    'a tool twice': call.replace('"name":"pay"',
                                 '"name":"pay","name":"look"'),
    'a tool twice, by its case': call.replace('"name":"pay"',
                                              '"name":"pay","NAME":"look"'),
    'an argument twice': call.replace('"a":1', '"a":1,"a":2'),
    'an argument twice, far down': call.replace('"a":1',
                                                '"a":[{"b":{"c":1,"c":2}}]'),
    'a tool under another case alone': call.replace('"name"', '"Name"'),
    'an answer': '{"jsonrpc":"2.0","id":1,"result":{}}',
    'another version': call.replace('2.0', '1.0'),
    'a member more': call.replace('"id":1', '"id":1,"extra":1'),
    'no tool': call.replace('"name":"pay",', ''),
    'arguments in a list': call.replace('{"a":1}', '[1]'),
    'parameters in a list': '{"jsonrpc":"2.0","id":1,"method":"ping",' +
      '"params":[1]}',
    'an id that is an object': call.replace('"id":1', '"id":{}'),
    'a byte order mark': '\ufeff' + call,
    'half a pair as a name': call.replace('"a":1', '"\\ud800":1'),
    'too deep': call.replace('{"a":1}', '{"a":' + '['.repeat(70) +
      ']'.repeat(70) + '}')
  };
  Object.keys(refused).forEach(function (name) {
    const got = read(refused[name]);
    t.check(!got.message && got.why, '3. refused: ' + name, got.why);
  });
  t.check(!read(Buffer.from([0x7b, 0xff, 0x7d])).message,
    '3. refused: bytes that are not UTF-8');
  t.check(!read('', { body: call }).message && !read(call, { body: call })
    .message, '3. refused: a body as text');
  [{ 'x-envoy-auth-partial-body': 'true' }, { 'content-length': '3' },
    { 'content-encoding': 'gzip' }, { 'content-type': 'text/plain' },
    { 'content-type': 'application/json; charset=utf-16' },
    { 'mcp-method': 'ping' }, { 'mcp-name': 'look' }]
    .forEach(function (headers) {
      t.check(!read(call, {}, headers).message, '3. refused: ' +
        JSON.stringify(headers));
    });
  t.check(read(call, {}, { 'x-envoy-auth-partial-body': 'false',
    'content-length': String(call.length), 'mcp-method': 'tools/call',
    'mcp-name': 'pay' }).message, '3. and headers that agree are none');
  log.debug('Leaving bodies().');
}

function rule(over) {
  log.debug('Entering rule().');
  log.debug('Leaving rule().');
  return Object.assign({ path: '/a/{id}', method: 'GET', action: 'read',
                         type: 'thing', id: '{id}' }, over || {});
}

function rules(t) {
  log.debug('Entering rules().');
  const code = function (over) {
    return Rules.parse(JSON.stringify(rule(over))).code || '';
  };
  t.equal(code(), '', '4. a rule is read');
  [{ path: 'a' }, { path: '/a/**/b' }, { path: '/a//b' }, { path: '/a?b' },
    { path: '/a/%41' }, { path: '/a;b' }, { path: '/{id}/{id}' },
    { path: '/a/../b' }, { path: '/{tool}' }, { method: 'TRACE' },
    { method: '' }, { rpc: 'ping' }, { tool: 'pay' }, { query: 'yes' },
    { action: '' }, { action: 'a{id}' }, { type: '' }, { id: '' },
    { id: '{other}' }, { id: '{tool}' }, { id: '{id' }, { extra: '1' },
    { path: 5 }, { action: 'STS-AUTHZEN-0001' }].forEach(function (over) {
    t.equal(code(over), Rules.CODE_RULE, '4. refused: ' +
      JSON.stringify(over));
  });
  ['', 'x', '[]', 'null', '1'].forEach(function (text) {
    t.equal(Rules.parse(text).code, Rules.CODE_RULE, '4. refused: ' + text);
  });
  const two = function (a, b) {
    return Rules.listOf([rule(a), rule(b)].map(JSON.stringify)).problems
      .length;
  };
  t.equal(two({}, { path: '/a/{name}', id: '{name}' }), 1,
    '4. two for the same requests');
  t.equal(two({ method: 'POST' }, { method: 'POST', rpc: 'ping' }), 1,
    '4. two of which one reads the body');
  t.equal(two({}, { method: 'POST' }), 0, '4. two that do not meet');
  const stored = Rules.parse(JSON.stringify(rule({ query: 'refuse' }))).rule;
  t.equal(Rules.valueOf(stored), JSON.stringify(rule()),
    '4. what is stored has no empty member');
  log.debug('Leaving rules().');
}

function specific(t) {
  log.debug('Entering specific().');
  const list = ['/a/**', '/a/{x}', '/a/b', '/a/{x}/c', '/a/b/**', '/a/']
    .map(function (path) {
      // An action has no braces.
      return Rules.parse(rule({ path: path,
        action: path.replace(/[{}]/g, ''), id: 'r' })).rule;
    });
  const action = function (from, path) {
    const got = Rules.named(from, { path: path, method: 'GET' });
    return got.rule ? got.rule.action : got.why;
  };
  [['/a/b', '/a/b'], ['/a/z', '/a/x'], ['/a/z/c', '/a/x/c'],
    ['/a/b/c', '/a/b/**'], ['/a/z/d', '/a/**'], ['/a/', '/a/'],
    ['/a', 'none'], ['/z', 'none'], ['/A/z', 'case'], ['/a/B', 'case']]
    .forEach(function (row) {
      t.equal(action(list, row[0]), row[1], '5. ' + row[0]);
      t.equal(action(list.slice().reverse(), row[0]), row[1],
        '5. ' + row[0] + ', the other way round');
    });
  const named = Rules.named([Rules.parse(rule()).rule],
    { path: '/a/$&', method: 'GET' });
  t.equal(named.id, '$&', '5. a name\'s value is put in as it is');
  log.debug('Leaving specific().');
}

function ready(t) {
  log.debug('Entering ready().');
  const set = Rules.mcpSet('/mcp', 'files');
  const read = Rules.listOf(set.map(Rules.valueOf));
  t.check(read.rules.length === 8 && !read.problems.length,
    '7. eight rules that stand together', JSON.stringify(read.problems));
  const ask = function (rpc, tool, method) {
    const got = Rules.named(read.rules, { path: '/mcp',
      method: method || 'POST', rpc: rpc, tool: tool });
    return got.rule ? got.rule.action + ' ' + got.id : got.why;
  };
  t.equal(ask('initialize'), 'mcp.connect files', '7. initialize');
  t.equal(ask('tools/list'), 'mcp.list files', '7. the list');
  t.equal(ask('tools/call', 'pay'), 'mcp.call pay', '7. a call');
  t.equal(ask('', '', 'GET'), 'mcp.connect files', '7. the stream');
  t.equal(ask('resources/read'), 'none', '7. nothing else');
  t.equal(ask('Tools/Call', 'pay'), 'case', '6. a method by its case');
  const own = read.rules.concat(Rules.parse({ path: '/mcp', method: 'POST',
    rpc: 'tools/call', tool: 'pay', action: 'payroll.pay', type: 'tool',
    id: 'payroll' }).rule);
  const mine = function (tool) {
    const got = Rules.named(own, { path: '/mcp', method: 'POST',
      rpc: 'tools/call', tool: tool });
    return got.rule ? got.rule.action : got.why;
  };
  t.equal(mine('pay'), 'payroll.pay', '6. a tool\'s own rule');
  t.equal(mine('look'), 'mcp.call', '6. is not another tool\'s');
  t.equal(mine('PAY'), 'case', '6. and is not passed by its case');
  t.check(Rules.readsBody(own, { path: '/mcp', method: 'POST' }) &&
    !Rules.readsBody(own, { path: '/mcp', method: 'GET' }),
  '7. the body is read where a rule names an rpc');
  log.debug('Leaving ready().');
}

function approved(t) {
  log.debug('Entering approved().');
  const shown = { details: { invoice: 'inv-1', count: '2' },
                  payee: 'Acme', amount: '10.00', currency: 'EUR' };
  const args = { invoice: 'inv-1', count: 2, payee: 'Acme',
                 amount: '10.00', currency: 'EUR' };
  const is = function (over, less) {
    const given = Object.assign({}, args, over || {});
    delete given[less];
    return Request.isApproved(shown, given);
  };
  t.check(is(), '8. what was shown');
  t.check(!is({ amount: '99.00' }), '8. not another amount');
  t.check(!is({ note: 'x' }), '8. not one argument more');
  t.check(!is({}, 'payee'), '8. not one less');
  t.check(!is({ __proto__x: '1' }) && !is({ toString: 'x' }, 'payee'),
    '8. not a name every object has');
  log.debug('Leaving approved().');
}

function run(t) {
  log.debug('Entering run().');
  paths(t);
  heads(t);
  bodies(t);
  rules(t);
  specific(t);
  ready(t);
  approved(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ext_authz_reading',
  describe: 'a gateway\'s request is read one way only, and an ' +
            'application\'s rules say which question it is (#3257)',
  run: run
};
