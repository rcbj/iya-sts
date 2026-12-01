// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_claim_locales.ts
//
// ---------------------------------------------------------------------------
// CLAIM LANGUAGES, DRAWN IN THE BROWSER (#1328), from
// `portal_claim_locales.ts`'s operations. One cell at a time: a claim, a
// language tag, and a value — or, for an address, the six members. The
// fields are flat because a form does not nest. No script: every field is
// shown, and the note says which ones an address uses.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

const PAGE = kit.BASE + '/claim-languages';

const CLAIMS = ['name', 'given_name', 'family_name', 'middle_name',
  'nickname', 'address', 'profile', 'website'];

const ADDRESS = ['formatted', 'street_address', 'locality', 'region',
  'postal_code', 'country'];

/**
 * The claim-language page. A static utility class.
 */
class ClaimLocalePages {
  /**
   * One stored cell as a table row, with its remove control.
   *
   * @param claim - the claim name
   * @param tag - the language tag
   * @param shown - the value, already escaped
   * @param t - the translator
   * @returns the row
   */
  static row(claim: string, tag: string, shown: string, t: Json): string {
    return '<tr><td><code>' + kit.esc(claim) + '</code></td><td><code>' +
      kit.esc(tag) + '</code></td><td>' + shown + '</td><td>' +
      '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="claim" value="' + kit.esc(claim) + '">' +
      '<input type="hidden" name="locale" value="' + kit.esc(tag) + '">' +
      '<input type="hidden" name="remove" value="true">' +
      '<button type="submit">' + t.html('portalClaimLocales.remove') +
      '</button></form></td></tr>';
  }

  /**
   * `/portal/claim-languages`'s cards.
   *
   * @param view - `GET /account-api/localized-claims`'s answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static page(view: Json, ctx: Json): string {
    const t = ctx.t;
    const doc = (view && view.claims) || {};
    const rows: string[] = [];
    CLAIMS.forEach(function (claim: string): void {
      const bag = doc[claim];
      if (!bag || typeof bag !== 'object') {
        return;
      }
      Object.keys(bag).forEach(function (tag: string): void {
        const value = bag[tag];
        let shown = '';
        if (claim === 'address' && value && typeof value === 'object') {
          shown = ADDRESS.map(function (member: string): string {
            const one = value[member];
            return one ? kit.esc(member) + ': ' + kit.esc(String(one)) : '';
          }).filter(Boolean).join('<br>');
        } else if (typeof value === 'string') {
          shown = kit.esc(value);
        }
        if (shown) {
          rows.push(ClaimLocalePages.row(claim, tag, shown, t));
        }
      });
    });
    const options = CLAIMS.map(function (claim: string): string {
      return '<option value="' + claim + '">' + claim + '</option>';
    }).join('');
    const address = ADDRESS.map(function (member: string): string {
      const label = t.html('portalClaimLocales.' + member);
      return '<label for="cl-' + member + '">' + label + '</label>' +
        '<input type="text" id="cl-' + member + '" name="' + member +
        '" maxlength="4000" autocomplete="off">';
    }).join('');
    const list = '<div class="card"><h2>' +
      t.html('portalClaimLocales.heading') + '</h2>' +
      (rows.length
        ? '<table><tr><th>' + t.html('portalClaimLocales.thClaim') +
          '</th><th>' + t.html('portalClaimLocales.thLocale') +
          '</th><th>' + t.html('portalClaimLocales.thValue') +
          '</th><th></th></tr>' + rows.join('') + '</table>'
        : '<p class="sub">' + t.html('portalClaimLocales.none') + '</p>') +
      '</div>';
    const add = '<div class="card"><h2>' +
      t.html('portalClaimLocales.heading') + '</h2><p>' +
      t.html('portalClaimLocales.intro') + '</p>' +
      '<form method="post" action="' + PAGE + '">' +
      '<label for="cl-claim">' + t.html('portalClaimLocales.claim') +
      '</label><select id="cl-claim" name="claim" required>' + options +
      '</select>' +
      '<label for="cl-locale">' + t.html('portalClaimLocales.locale') +
      '</label><input type="text" id="cl-locale" name="locale" ' +
      'maxlength="64" required autocomplete="off">' +
      '<label for="cl-value">' + t.html('portalClaimLocales.value') +
      '</label><input type="text" id="cl-value" name="value" ' +
      'maxlength="4000" autocomplete="off">' +
      '<p class="note">' + t.html('portalClaimLocales.addressNote') +
      '</p>' + address +
      '<p><button type="submit">' + t.html('portalClaimLocales.save') +
      '</button></p></form></div>';
    return list + add;
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: PAGE, operation: '/account-api/localized-claims',
      render: ClaimLocalePages.page }
  ];
}

export = ClaimLocalePages;
