// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: frontchannel-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT FRONT-CHANNEL LOGOUT'S FAN-OUT (#444, `sts-logout`'s
// `frontchannel.rs`): who is told, at which URL, the markup and the policy,
// as `oauth-oidc/frontchannel_logout.ts` answers. Written by
// `tests/tools/crypto-vectors.js` as `frontchannel-node.json`
// (`STS_ONLY=frontchannel`); read by
// `rust/crates/sts-logout/tests/frontchannel_vectors.rs`.
//
// THE CLASS IS THE REAL ONE, over a table of clients invented here.
//
// It needs the compiled tree: run it in the tests image.
// ---------------------------------------------------------------------------

const path = require('path');

const RP = 'https://rp.example';

function client(uri, more) {
  return Object.assign({ known: true, redirect_uris: [RP + '/cb'],
                         frontchannel_logout_uri: uri,
                         frontchannel_logout_session_required: false }, more);
}

const CLIENTS = {
  plain: client(RP + '/out'),
  asks: client(RP + '/out', { frontchannel_logout_session_required: true }),
  query: client(RP + '/out?a=1&b="<\'', {
    frontchannel_logout_session_required: true }),
  silent: client(''),
  stranger: { known: false, redirect_uris: [] },
  script: client('javascript:alert(1)'),
  fragment: client(RP + '/out#x'),
  // An HTTP address on another host, on another port, and one of a client
  // with nothing to match it.
  elsewhere: client('https://other.example/out'),
  port: client('https://rp.example:8443/out', {
    redirect_uris: ['https://rp.example:8443/cb', RP + '/cb'] }),
  upper: client('HTTPS://RP.example:443/out'),
  unmatched: client(RP + '/out', { redirect_uris: [] }),
  'a "quoted" <client>': client('http://localhost:3000/out', {
    redirect_uris: ['http://localhost:3000/cb'],
    frontchannel_logout_session_required: true })
};

/**
 * Builds the recording.
 *
 * @param root - the compiled tree
 * @returns the clients, and each session with what Node answers for it
 */
function build(root) {
  const { FrontchannelLogout } =
    require(path.join(root, 'oauth-oidc', 'frontchannel_logout.js'));
  const made = new FrontchannelLogout(Object.assign(
    FrontchannelLogout.defaultDeps(), {
      applications: Object.assign({},
        require(path.join(root, 'common', 'applications.js')), {
          clientConfigOf: function (id) {
            return CLIENTS[id];
          }
        })
    }));
  const names = Object.keys(CLIENTS);
  const held = function (list) {
    const out = {};
    list.forEach(function (name, i) {
      out[name] = { first: 1000 - i, last: 1, count: 1, sub: 's',
                    iss: i % 2 ? 'https://sts.example/as/' + i + '?x= ' : '' };
    });
    return out;
  };
  const sessions = [
    {}, { id: 'empty', oidcClients: {} },
    { id: 'all of/them', oidcClients: held(names) },
    { id: 'unordered', oidcClients: {
      asks: { iss: 'https://i.example' }, plain: { first: 5 },
      silent: { first: 5 }, port: { first: 2 } } }
  ].concat(names.map(function (name) {
    return { id: 'one-' + name, oidcClients: held([name]) };
  }));
  return {
    clients: CLIENTS,
    issuer: 'https://sts.example/realm/a b',
    sessions: sessions.map(function (session) {
      const rows = made.notificationsFor(session,
                                         'https://sts.example/realm/a b');
      return { session: session, clients: made.clientsOf(session),
               rows: rows, html: made.render(rows),
               origins: made.frameOriginsOf(rows),
               policy: made.contentSecurityPolicyFor(rows) };
    })
  };
}

module.exports = { build: build };
