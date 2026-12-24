// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: session-management-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT SESSION MANAGEMENT's RECORDED ANSWERS (#444): what
// `oauth-oidc/session_management.js` makes of a session, a redirect URI and a
// request, and the OP iframe's two pages with the hash each script is
// admitted by. `rust/crates/sts-oauth/tests/session_management.rs` reads
// them; `crypto-vectors.js` writes the file.
//
// The salt of a `session_state` is random, so the Rust test takes it from the
// value recorded and makes the rest again.
// ---------------------------------------------------------------------------

const path = require('path');

const SESSIONS = [null, {}, { browserState: 'bs-1' },
  { authenticated: true, browserState: 'bs-2' },
  { authenticated: false, browserState: 'bs-3' },
  { authenticated: true, browserState: '' },
  { authenticated: true, browserState: null }];

const ADDRESSES = ['https://rp.example/cb', 'https://rp.example:8443/cb?x=1',
  'https://rp.example:443/cb', 'http://rp.example:80/', 'http://localhost:3000',
  'HTTPS://RP.Example/CB', 'https://b\u00fccher.example/cb',
  'https://user:pw@rp.example/cb', 'https://[2001:db8::1]:9443/cb',
  'com.example.app:/cb', 'myapp://cb', 'urn:ietf:wg:oauth:2.0:oob',
  'javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd',
  'not a url', '', '/cb', 'https://', '*', 'https://*.example/cb',
  ' https://rp.example/cb ', 'https://rp.example/cb#f'];

const REQUESTS = [['client', 'https://rp.example/cb', 'openid', 3],
  ['my client', 'https://rp.example:8443/cb', 'profile openid', 3],
  ['client', 'https://rp.example/cb', 'openid\tprofile', 0],
  ['client', 'https://rp.example/cb', 'openid', 4],
  ['client', 'https://rp.example/cb', 'profile', 3],
  ['client', 'https://rp.example/cb', 'openid2', 3],
  ['client', 'https://rp.example/cb', '', 3],
  ['client', 'com.example.app:/cb', 'openid', 3],
  ['', 'https://rp.example/cb', 'openid', 3]];

const LISTS = [[], [''], ['a'], ['a', 'b'], ['a', '', 'b', 'a'],
  ['', 'b', 'b']];

/**
 * Builds the recorded answers.
 *
 * @param root - the service's compiled tree
 * @returns the answers
 */
function build(root) {
  const config = require(path.join(root, 'common', 'config.js'));
  const sm = require(path.join(root, 'oauth-oidc', 'session_management.js'));
  const asked = function () {
    return REQUESTS.map(function (one) {
      return { args: one.slice(0, 3), session: SESSIONS[one[3]],
               out: sm.sessionStateFor(one[0], one[1], one[2],
                                       SESSIONS[one[3]]) };
    });
  };
  const out = {
    cookie: sm.COOKIE, path: sm.IFRAME_PATH,
    pages: [false, true].map(function (accounts) {
      return { accounts: accounts, page: sm.iframePage(accounts),
               scriptSource: sm.scriptHashFor(accounts) };
    }),
    states: SESSIONS.map(function (one) {
      return { session: one, out: sm.browserStateOf(one) };
    }),
    lists: LISTS.map(function (one) {
      return { states: one, out: sm.browserStatesValue(one) };
    }),
    origins: ADDRESSES.map(function (one) {
      return { address: one, out: sm.originOf(one) };
    }),
    cookies: []
  };
  config.setOverride('oauth2.sessionManagement', false);
  out.off = asked();
  config.setOverride('oauth2.sessionManagement', true);
  out.on = asked();
  config.clearOverride('oauth2.sessionManagement');
  [false, true].forEach(function (secure) {
    ['', 'bs', 'a.b'].forEach(function (state) {
      out.cookies.push({ state: state, secure: secure,
                         out: sm.cookieLine(state, secure) });
    });
  });
  return out;
}

module.exports = { build: build };
