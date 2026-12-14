// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_admin.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → REGISTRATION (#1395), DRAWN FROM ITS VIEW ALONE.
//
// Draws `/admin/registration` from `GET /admin-api/registration/pending`,
// with the links view composed beside it. Approve, reject and revoke post
// to `/admin/registration`. The Self-service settings are the existing
// settings forms. This module requires other `web_` modules only, logs
// nothing, and is bundled for a browser.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import SettingsForms = require('./web_settings');

type Json = any;

const PAGE = '/admin/registration';

/**
 * Draws Registration from the pending view and the composed links view.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class RegistrationAdmin {
  /**
   * Draws the page's body. A sparse view still draws the headings.
   *
   * @param view - the pending answer, plus `links` when composed
   * @param ctx - the render context (`WebKit.context()`)
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const page = view || {};
    const t = (ctx && ctx.t) || RegistrationAdmin.quiet();
    const counts = page.counts || {};
    const people = Array.isArray(page.people) ? page.people : [];
    const linkView = page.links || {};
    const links = Array.isArray(linkView.rows) ? linkView.rows
      : (Array.isArray(page.links) ? page.links : []);
    const tiles = '<div class="tiles">' +
      kit.tile(String(counts.pending || 0),
               t.text('console.registration.pending')) +
      kit.tile(String(counts['pending-verification'] || 0),
               t.text('console.registration.verification')) +
      kit.tile(String(counts['pending-approval'] || 0),
               t.text('console.registration.approval')) +
      kit.tile(String(counts.inactive || 0),
               t.text('console.registration.inactive')) +
      '</div>';
    const lead = '<p>' + t.html('console.registration.lead') + '</p>';
    const write = ctx && ctx.write;
    const gate = write ? '' : '<p class="sub">' +
      t.html('console.registration.needsWrite') + '</p>';
    const personRows = people.map(function (row: Json): string {
      return RegistrationAdmin.personRow(row, t, write);
    }).join('');
    const held = '<h2>' + t.html('console.registration.heading') +
      '</h2>' + kit.frame('<table class="grid"><thead><tr><th>' +
      t.html('console.registration.person') + '</th><th>' +
      t.html('console.registration.status') + '</th><th>' +
      t.html('console.registration.origin') + '</th><th></th></tr>' +
      '</thead><tbody>' + (personRows || '<tr><td colspan="4">' +
      t.html('console.registration.empty') + '</td></tr>') +
      '</tbody></table>');
    const linkRows = links.map(function (row: Json): string {
      return RegistrationAdmin.linkRow(row, t, write);
    }).join('');
    const linked = '<h2>' + t.html('console.registration.links') +
      '</h2>' + kit.frame('<table class="grid"><thead><tr><th>' +
      t.html('console.registration.person') + '</th><th>' +
      t.html('console.registration.relationship') + '</th><th>' +
      t.html('console.registration.subject') + '</th><th></th></tr>' +
      '</thead><tbody>' + (linkRows || '<tr><td colspan="4">' +
      t.html('console.registration.empty') + '</td></tr>') +
      '</tbody></table>');
    let settings = '';
    if (page.settings && page.settings.groups) {
      settings = SettingsForms.forms(page.settings, PAGE, undefined, t);
    }
    return tiles + lead + gate + held + linked + settings;
  }

  /**
   * One person, with Approve and Reject when the reader may write.
   *
   * @param row - one person
   * @param t - the translator
   * @param write - whether the reader may post
   * @returns the row
   */
  static personRow(row: Json, t: Json, write: boolean): string {
    const esc = kit.esc;
    const name = String((row && row.username) || '');
    const buttons = write
      ? RegistrationAdmin.act('approve', name,
          t.html('console.registration.approve')) + ' ' +
        RegistrationAdmin.act('reject', name,
          t.html('console.registration.reject'))
      : '';
    return '<tr><td><code>' + esc(name) + '</code></td><td>' +
      esc(row && row.status) + '</td><td>' + esc(row && row.origin) +
      '</td><td>' + buttons + '</td></tr>';
  }

  /**
   * One stored link, with Revoke when the reader may write.
   *
   * @param row - one link
   * @param t - the translator
   * @param write - whether the reader may post
   * @returns the row
   */
  static linkRow(row: Json, t: Json, write: boolean): string {
    const esc = kit.esc;
    const name = String((row && row.username) || '');
    const value = String((row && row.value) || '');
    const button = write
      ? RegistrationAdmin.revoke(name, value,
          t.html('console.registration.revoke'))
      : '';
    return '<tr><td><code>' + esc(name) + '</code></td><td>' +
      esc(row && row.relationship) + '</td><td>' +
      esc(row && row.subject) + '</td><td>' + button + '</td></tr>';
  }

  /**
   * Approve or reject for one person.
   *
   * @param action - approve or reject
   * @param username - the person
   * @param label - the button, already translated
   * @returns the form
   */
  static act(action: string, username: string, label: string): string {
    const esc = kit.esc;
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      '<input type="hidden" name="username" value="' + esc(username) +
      '"><button type="submit">' + label + '</button></form>';
  }

  /**
   * Revoke one stored link value.
   *
   * @param username - the person
   * @param value - the stored federation link
   * @param label - the button, already translated
   * @returns the form
   */
  static revoke(username: string, value: string, label: string): string {
    const esc = kit.esc;
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="revoke">' +
      '<input type="hidden" name="username" value="' + esc(username) +
      '"><input type="hidden" name="value" value="' + esc(value) +
      '"><button type="submit">' + label + '</button></form>';
  }

  /**
   * A translator that draws nothing, so a view with no context still
   * returns markup instead of throwing.
   *
   * @returns html and text
   */
  static quiet(): Json {
    const empty = function (): string {
      return '';
    };
    return { html: empty, text: empty };
  }
}

export = RegistrationAdmin;
