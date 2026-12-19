// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/redirect_uri_notes.js
//
// ---------------------------------------------------------------------------
// WHAT A RETURN ADDRESS IS FOR, ON THE PAGE (#1649).
//
// The field grid used to put the schema sentence in a truncated title and
// nowhere else. A title is not a place an administrator can read what
// oauthRedirectUri, the SAML assertion consumer service, WS-Federation's
// wreply or GNAP's finish URI is used for. The cell now draws that
// sentence, and the same sentence is drawn beside the name on the entry's
// attribute table and on an observed address.
//
// WHY IN PROCESS (tests/CLAUDE.md's first question): the claim is about
// markup WebKit.fieldGridCell() returns. Nothing is sent over HTTP.
// ---------------------------------------------------------------------------

const WebKit = require('../admin-ui/web_kit');

const log = require('bunyan').createLogger({
  name: 'redirect_uri_notes',
  level: process.env.LOG_LEVEL || 'info' });

// The four redirect attributes, then the two other browser returns and the
// two logout endpoints. A phrase each sentence must carry, so a rewrite
// that drops the protocol's own name fails here.
const EXPECTED = {
  oauthRedirectUri: 'redirect_uri',
  samlAssertionConsumerService: 'SAML 1.1',
  wsfedReplyUrl: 'wreply',
  gnapFinishUri: 'interaction finish',
  oauthPostLogoutRedirectUri: 'post_logout_redirect_uri',
  oauthClaimsRedirectUri: 'claims_redirect_uri',
  samlSingleLogoutService: 'not the assertion consumer',
  wsfedSignOutUri: 'wsignoutcleanup1.0'
};

/**
 * One field cell, with a storage sentence that is not the use note.
 *
 * @param attribute - the attribute
 * @param type - `array` or `string`
 * @returns the cell as HTML
 */
function cellOf(attribute, type) {
  log.debug("Entering cellOf().");
  const html = WebKit.fieldGridCell({
    attribute: attribute,
    type: type,
    families: ['oauth2'],
    everyFamily: false,
    what: 'How the value is stored.'
  }, {}, {});
  log.debug("Leaving cellOf().");
  return html;
}

/**
 * The use line's text, or '' when the cell has none.
 *
 * @param html - the cell
 * @returns the text inside fg-use, entities left as escaped
 */
function useLine(html) {
  log.debug("Entering useLine().");
  const found = String(html).match(
    /<div class="fg-use">([\s\S]*?)<\/div>/);
  log.debug("Leaving useLine().");
  return found ? found[1] : '';
}

/**
 * The claims.
 *
 * @param t - the harness
 */
function run(t) {
  log.debug("Entering run().");
  const names = Object.keys(EXPECTED);
  t.check(names.length === 8 &&
          Object.keys(WebKit.FIELD_USE_NOTES).length === 8 &&
          names.every(function (name) {
            return WebKit.FIELD_USE_NOTES[name] &&
              WebKit.FIELD_USE_NOTES[name].indexOf(EXPECTED[name]) >= 0;
          }),
          '1. eight return addresses, each naming what the specification ' +
          'calls the address');

  const missing = names.filter(function (name) {
    const html = cellOf(name, 'array');
    const line = useLine(html);
    const title = html.indexOf('title="How the value is stored."');
    return line !== WebKit.esc(WebKit.fieldUseNote(name)) ||
      title < 0 || html.indexOf('fg-use') < title;
  });
  t.check(missing.length === 0,
          '2. each list field draws the sentence on the page, after the ' +
          'storage tooltip, escaped',
          missing.join(', '));

  const asText = cellOf('oauthRedirectUri', 'string');
  t.check(useLine(asText) ===
          WebKit.esc(WebKit.fieldUseNote('oauthRedirectUri')) &&
          /<label class="fg-name"/.test(asText),
          '3. a single-valued return address draws the same sentence');

  const plain = cellOf('oauthClientId', 'array');
  t.check(!/fg-use/.test(plain) &&
          WebKit.fieldUseNote('oauthClientId') === '' &&
          WebKit.fieldUseNote('ldapBindDn') === '' &&
          WebKit.fieldUseHtml('appName') === '',
          '4. an identifier, a bind DN and a name are not given a ' +
          'redirect sentence');

  const apostrophe = WebKit.fieldUseNote('samlAssertionConsumerService');
  t.check(apostrophe.indexOf("2.0's") >= 0 &&
          useLine(cellOf('samlAssertionConsumerService', 'array'))
            .indexOf('2.0&apos;s') >= 0,
          '5. an apostrophe in the sentence is escaped in the cell');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'redirect URI notes',
  describe: 'the application form says what each return address is used ' +
            'for, on the page (#1649)',
  run: run
};
