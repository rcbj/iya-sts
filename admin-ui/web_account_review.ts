// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: admin-ui/web_account_review.ts
// ---------------------------------------------------------------------------
// Draws Directory > Account review (ASVS 5.0.0 14.2.7) from its management
// API answer: one page of the realm's dormant or disabled accounts, out of
// `common/account_review.ts`'s index, each linking to the person's page
// where an administrator decides what to do, and the page's settings.
// Listing deletes nobody.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import SettingsForms = require('./web_settings');

type Json = any;

const PAGE = '/admin/account-review';

/**
 * Draws Account review. A static utility class; it holds no state.
 */
class AccountReviewPage {
  /**
   * Draws the page's body from its view.
   *
   * @param view - the answer of `GET /admin-api/account-review`
   * @param ctx - the render context; the server's own drawing passes none
   * @returns the body as HTML
   */
  static render(view: Json, ctx?: Json): string {
    const context = ctx || kit.context();
    const t = context.t;
    const list = view.list === 'disabled' ? 'disabled' : 'dormant';
    const rows: Json[] = Array.isArray(view.rows) ? view.rows : [];
    const switcher = '<p>' + ['dormant', 'disabled'].map(function (one:
        string): string {
      const label = t.html('consoleAccountReview.list.' + one);
      return one === list ? '<strong>' + label + '</strong>'
        : '<a href="' + kit.esc(PAGE + '?list=' + one) + '">' + label +
          '</a>';
    }).join(' · ') + '</p>';
    const basis = function (row: Json): string {
      return t.html('consoleAccountReview.basis.' +
        (['sign-in', 'mfa', 'created', 'backfill'].indexOf(row.basis) >= 0
          ? row.basis : 'created'));
    };
    const table = rows.length
      ? '<table class="grid"><thead><tr><th>' +
        t.html('consoleAccountReview.colPerson') + '</th><th>' +
        t.html(list === 'disabled' ? 'consoleAccountReview.colDisabled'
                                   : 'consoleAccountReview.colLast') +
        '</th><th>' + t.html('consoleAccountReview.colBasis') + '</th><th>' +
        t.html('consoleAccountReview.colDays') + '</th></tr></thead><tbody>' +
        rows.map(function (row: Json): string {
          const when = list === 'disabled' ? row.disabledAt : row.lastSignIn;
          return '<tr><td><a href="' + kit.esc('/admin/users?user=' +
              encodeURIComponent(String(row.username || ''))) + '">' +
            kit.esc(row.username || row.subject) + '</a>' +
            (row.service ? ' <em>' +
              t.html('consoleAccountReview.service') + '</em>' : '') +
            '</td><td>' + kit.esc(when ? kit.whenText(Date.parse(when))
                                       : '') +
            '</td><td>' + basis(row) + '</td><td>' +
            kit.esc(String(row.idleDays)) + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p>' + t.html('consoleAccountReview.none') + '</p>';
    const more = view.next
      ? '<p><a href="' + kit.esc(PAGE + '?list=' + list + '&after=' +
          encodeURIComponent(String(view.next))) + '">' +
        t.html('consoleAccountReview.next') + '</a></p>'
      : '';
    return kit.note('<p>' + t.html('consoleAccountReview.intro') + '</p>') +
      switcher +
      '<div class="tiles">' +
      kit.tile(view.dormantAfterDays,
               t.text('consoleAccountReview.tileDormant')) +
      kit.tile(view.disabledReviewAfterDays,
               t.text('consoleAccountReview.tileDisabled')) +
      kit.tile(view.deleteDormantAfterDays || 0,
               t.text('consoleAccountReview.tileDelete')) +
      '</div>' +
      '<p>' + t.html(list === 'disabled'
        ? 'consoleAccountReview.cutoffDisabled'
        : 'consoleAccountReview.cutoffDormant', {
          days: String(view.days),
          cutoff: kit.whenText(Date.parse(view.cutoff)) }) + '</p>' +
      kit.frame(table) + more +
      (view.complete === false && !rows.length
        ? '<p>' + t.html('consoleAccountReview.incomplete') + '</p>' : '') +
      kit.note('<p>' + t.html(view.deleting
        ? 'consoleAccountReview.deleteOn' : 'consoleAccountReview.deleteOff',
        { days: String(view.deleteDormantAfterDays || 0) }) + '</p>') +
      SettingsForms.forms(view.settings, PAGE, ['Account review'], t);
  }
}

export = AccountReviewPage;
