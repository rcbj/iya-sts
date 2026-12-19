// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_self_service.ts
//
// ---------------------------------------------------------------------------
// `/portal/self-service`, THE HOSTED SELF-SERVICE PAGE (#1395 phase 3),
// DRAWN IN THE BROWSER from `GET /account-api/self-service`
// (`portal_registration.ts`'s `selfServiceView()`).
//
// One card per section, each drawn only while its switch is on: the
// profile attributes a person may change, the local mechanisms, the
// linked providers and the ones that can be connected, the sign-on
// sessions, the export, marketing consent and deletion. Every form posts
// to `/portal/self-service/<act>`, which the runtime sends to the
// `/account-api/self-service/<act>` operation that mirrors it. The page
// holds no rule of its own: what is offered is the view's, and every
// refusal (the last way in, a name outside the allowlist, a stale sign-in)
// is the operation's, drawn as the runtime draws any refusal.
//
// A profile attribute is its own form, so a save writes that attribute
// and nothing else, and a value held several times is one line each
// (`data-lines`). The deletion box is `data-boolean`, the operation's
// `confirm`. The runtime's `typedFields()` turns both into the types the
// operation takes and `data-object` gathers `attributes.<name>`.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

const PATH = kit.BASE + '/self-service';

/**
 * `/portal/self-service`. A static utility class.
 */
class SelfServicePages {
  /**
   * A form that posts one act, with hidden fields and one button.
   *
   * @param act - the act's path under the page, `/profile` and so on
   * @param fields - the hidden fields
   * @param label - the button's text, already escaped
   * @param danger - whether the button is the red one
   * @returns the form's HTML
   */
  static act(act: string, fields: Record<string, string>, label: string,
             danger: boolean): string {
    return '<form method="post" action="' + kit.esc(PATH + act) + '" ' +
      'class="inline-form">' +
      Object.keys(fields).map(function (name: string): string {
        return '<input type="hidden" name="' + kit.esc(name) + '" value="' +
          kit.esc(fields[name]) + '">';
      }).join('') +
      '<button type="submit"' + (danger ? ' class="danger"' : '') + '>' +
      label + '</button></form>';
  }

  /**
   * An instant in milliseconds, in the reader's language, or a dash.
   *
   * @param ms - milliseconds since the epoch
   * @param t - the translator
   * @returns the text, escaped
   */
  static when(ms: Json, t: Json): string {
    const n = Number(ms) || 0;
    return n > 0 ? kit.esc(t.date(n)) : '&mdash;';
  }

  /**
   * The profile card: one form per attribute the person may change.
   *
   * @param profile - the view's `profile`
   * @param t - the translator
   * @returns the card's HTML
   */
  static profile(profile: Json, t: Json): string {
    const names: string[] = profile.names || [];
    const values: Json = profile.values || {};
    const rows = names.map(function (name: string, i: number): string {
      const held: string[] = Array.isArray(values[name])
        ? values[name].map(String) : [];
      const field = 'attributes.' + name;
      const id = 'ss-attr-' + i;
      return '<form method="post" action="' + kit.esc(PATH + '/profile') +
        '" data-lines="' + kit.esc(field) + '" data-object="attributes" ' +
        'class="ss-attr"><label for="' + id + '"><code>' + kit.esc(name) +
        '</code></label> <textarea id="' + id + '" name="' +
        kit.esc(field) + '" rows="' + Math.max(1, held.length) + '">' +
        kit.esc(held.join('\n')) + '</textarea> <button type="submit">' +
        t.html('portalSelfService.save') + '</button></form>';
    }).join('');
    return '<div class="card"><h2>' +
      t.html('portalSelfService.profileHeading') + '</h2><p class="sub">' +
      t.html('portalSelfService.profileSub') + '</p>' +
      (rows || '<p class="sub">' + t.html('portalSelfService.none') +
       '</p>') + '</div>';
  }

  /**
   * The mechanisms card: a password, each passkey and an authenticator
   * app, each with Remove. The last way in is refused by the operation.
   *
   * @param m - the view's `mechanisms`
   * @param t - the translator
   * @returns the card's HTML
   */
  static mechanisms(m: Json, t: Json): string {
    const remove = t.html('portalSelfService.remove');
    let body = '';
    if (!m.readable) {
      body = '<p class="sub">' + t.html('portalSelfService.unread') + '</p>';
    } else {
      const rows: string[] = [];
      if (m.password) {
        rows.push('<tr><td>' + t.html('portalSelfService.password') +
          '</td><td>' + SelfServicePages.act('/mechanisms/remove',
            { kind: 'password' }, remove, true) + '</td></tr>');
      }
      (m.keys || []).forEach(function (key: Json): void {
        rows.push('<tr><td>' + t.html('portalSelfService.passkey') +
          (key.name ? ' <code>' + kit.esc(key.name) + '</code>' : '') +
          '</td><td>' + SelfServicePages.act('/mechanisms/remove',
            { kind: 'passkey', id: String(key.id || '') }, remove, true) +
          '</td></tr>');
      });
      if (m.totp) {
        rows.push('<tr><td>' + t.html('portalSelfService.totp') +
          '</td><td>' + SelfServicePages.act('/mechanisms/remove',
            { kind: 'totp' }, remove, true) + '</td></tr>');
      }
      body = rows.length
        ? '<table><tr><th>' + t.html('portalSelfService.mechanism') +
          '</th><th></th></tr>' + rows.join('') + '</table>'
        : '<p class="sub">' + t.html('portalSelfService.none') + '</p>';
    }
    return '<div class="card"><h2>' +
      t.html('portalSelfService.mechanismsHeading') + '</h2><p class="sub">' +
      t.html('portalSelfService.mechanismsSub') + '</p>' + body + '</div>';
  }

  /**
   * The linked providers card: each link with Disconnect where that is
   * offered, and a Connect button per provider.
   *
   * @param links - the view's `links`
   * @param t - the translator
   * @returns the card's HTML
   */
  static links(links: Json, t: Json): string {
    const linked: Json[] = links.linked || [];
    const providers: Json[] = links.providers || [];
    const table = linked.length
      ? '<table><tr><th>' + t.html('portalSelfService.provider') +
        '</th><th>' + t.html('portalSelfService.subject') + '</th><th>' +
        '</th></tr>' + linked.map(function (one: Json): string {
          return '<tr><td><code>' + kit.esc(one.relationship) +
            '</code></td><td><code>' + kit.esc(one.subject) +
            '</code></td><td>' + (links.unlink
              ? SelfServicePages.act('/links/unlink',
                  { relationship: String(one.relationship || ''),
                    subject: String(one.subject || '') },
                  t.html('portalSelfService.disconnect'), true)
              : '') + '</td></tr>';
        }).join('') + '</table>'
      : '<p class="sub">' + t.html('portalSelfService.noLinks') + '</p>';
    const connect = providers.length
      ? '<p>' + providers.map(function (one: Json): string {
          return SelfServicePages.act('/links/start',
            { relationship: String(one.id || ''), back: PATH },
            t.html('portalSelfService.connect',
                   { name: String(one.name || one.id || '') }), false);
        }).join(' ') + '</p>'
      : '';
    return '<div class="card"><h2>' +
      t.html('portalSelfService.linksHeading') + '</h2><p class="sub">' +
      t.html('portalSelfService.linksSub') + '</p>' + table + connect +
      '</div>';
  }

  /**
   * The sessions card: each sign-on session with End.
   *
   * @param sessions - the view's `sessions`
   * @param t - the translator
   * @returns the card's HTML
   */
  static sessions(sessions: Json, t: Json): string {
    const rows: Json[] = sessions.rows || [];
    const body = !sessions.readable
      ? '<p class="sub">' + t.html('portalSelfService.unread') + '</p>'
      : rows.length
        ? '<table><tr><th>' + t.html('portalSelfService.started') +
          '</th><th>' + t.html('portalSelfService.lastSeen') + '</th><th>' +
          '</th></tr>' + rows.map(function (one: Json): string {
            return '<tr><td>' + SelfServicePages.when(one.started, t) +
              (one.current ? ' <small>' +
                t.html('portalSelfService.current') + '</small>' : '') +
              '</td><td>' + SelfServicePages.when(one.lastSeen, t) +
              '</td><td>' + SelfServicePages.act('/sessions/end',
                { id: String(one.id || '') },
                t.html('portalSelfService.end'), true) + '</td></tr>';
          }).join('') + '</table>'
        : '<p class="sub">' + t.html('portalSelfService.none') + '</p>';
    return '<div class="card"><h2>' +
      t.html('portalSelfService.sessionsHeading') + '</h2><p class="sub">' +
      t.html('portalSelfService.sessionsSub') + '</p>' + body + '</div>';
  }

  /**
   * The export, marketing and deletion card.
   *
   * @param view - the whole view
   * @param t - the translator
   * @returns the card's HTML, or '' when none of the three is offered
   */
  static data(view: Json, t: Json): string {
    const parts: string[] = [];
    if (view.exportOffered) {
      parts.push('<h3>' + t.html('portalSelfService.exportHeading') +
        '</h3><p class="sub">' + t.html('portalSelfService.exportSub') +
        '</p>' + SelfServicePages.act('/export', {},
          t.html('portalSelfService.export'), false));
    }
    // MARKETING (#1395): the withdrawal for a person who accepted, and the
    // opt-in beside it (rcbj, 2026-12-19) for one who did not, while the
    // realm offers marketing consent.
    const m = view.marketing || {};
    if (m.offered && m.accepted) {
      parts.push('<h3>' + t.html('portalSelfService.marketingHeading') +
        '</h3><p class="sub">' + t.html('portalSelfService.marketingSub') +
        '</p>' + SelfServicePages.act('/marketing/withdraw', {},
          t.html('portalSelfService.withdraw'), true));
    } else if (m.offered && m.canAccept) {
      parts.push('<h3>' + t.html('portalSelfService.marketingHeading') +
        '</h3><p class="sub">' +
        t.html('portalSelfService.marketingAcceptSub') + '</p>' +
        SelfServicePages.act('/marketing/accept', {},
          t.html('portalSelfService.marketingAccept'), false));
    }
    if (view.deletion && view.deletion.offered) {
      parts.push('<h3>' + t.html('portalSelfService.deletionHeading') +
        '</h3><p class="sub">' + t.html('portalSelfService.deletionSub') +
        '</p><form method="post" action="' + kit.esc(PATH + '/deletion') +
        '" data-boolean="confirm"><p><label><input type="checkbox" ' +
        'name="confirm" value="true" required> ' +
        t.html('portalSelfService.deletionConfirm') + '</label></p>' +
        '<button type="submit" class="danger">' +
        t.html('portalSelfService.delete') + '</button></form>');
    }
    return parts.length
      ? '<div class="card"><h2>' + t.html('portalSelfService.dataHeading') +
        '</h2>' + parts.join('') + '</div>'
      : '';
  }

  /**
   * The page's body.
   *
   * @param view - `GET /account-api/self-service`'s answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const v = view || {};
    if (!v.enabled) {
      return '<div class="card"><p class="sub">' +
        t.html('portalSelfService.off') + '</p></div>';
    }
    const cards = [
      v.profile && v.profile.offered
        ? SelfServicePages.profile(v.profile, t) : '',
      v.mechanisms && v.mechanisms.offered
        ? SelfServicePages.mechanisms(v.mechanisms, t) : '',
      v.links && v.links.offered ? SelfServicePages.links(v.links, t) : '',
      v.sessions && v.sessions.offered
        ? SelfServicePages.sessions(v.sessions, t) : '',
      SelfServicePages.data(v, t)
    ].join('');
    return '<div class="card"><p class="sub">' +
      t.html('portalSelfService.sub') + '</p></div>' +
      (cards || '<div class="card"><p class="sub">' +
       t.html('portalSelfService.nothing') + '</p></div>');
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: PATH, operation: '/account-api/self-service',
      render: SelfServicePages.render }
  ];
}

export = SelfServicePages;
