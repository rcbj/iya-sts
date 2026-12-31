// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_client_display.ts
//
// ---------------------------------------------------------------------------
// WHO IS ASKING, DRAWN IN THE BROWSER (#1300, 2026-11-04).
//
// OpenID Connect Registration section 2: a client's `logo_uri` — "the
// server SHOULD display this image to the End-User during approval" — and
// its `policy_uri` and `tos_uri`, which the OP SHOULD display too. The
// sign-in pages' views and the consent screen's carry them as
// `clientDisplay` (`Authn.clientDisplay()`, over
// `applications.clientDisplayOf()`), and the sign-in surface's frame
// (`web_authn_pages.ts`) draws this above whichever page the view is for,
// so every page of the surface that knows the client shows the same thing
// the same way: the client's name, its logo as an `<img>` whose alternative
// text is that name, and its two documents as links that open in a new tab
// with `rel="noopener noreferrer"`.
//
// THE TWO DOCUMENTS ARE OUTSIDE SITES, AND ASK FIRST (ASVS 5.0.0 3.7.3,
// 2026-11-30): each link carries `data-sts-leaving="ask"`, which the
// surface's `WebLeaving.installMarked()` holds for the leaving notice. The
// value is written here rather than imported, because this module requires
// nothing; `tests/leaving_notice.js` holds it to `WebLeaving`'s.
//
// THE BROWSER LOADS THE LOGO STRAIGHT FROM THE CLIENT; THIS SERVICE NEVER
// FETCHES IT. The page's `img-src` names every https origin of the
// untagged logo and of every language-tagged one (`ShellDocument`'s
// `images`): the document is not reloaded when the language changes.
// `referrerpolicy="no-referrer"` keeps the pending sign-in's address off
// the request the browser makes for the image.
//
// A CLIENT FROM ITS OWN METADATA DOCUMENT (#3516) carries `document`: the
// host its client_id proves is drawn beside the name it gives itself, with a
// sentence where nobody here has reviewed it and another where it is still
// being developed (draft-ietf-oauth-client-id-metadata-document-03, sections
// 10.6, 10.10 and 10.13), and a third where every address it registers is on
// the person's own machine, so nothing proves which program there is asking
// (#3716). Its logo is a copy on this origin, the one address
// that is not https in the text.
//
// A view with no `clientDisplay` — no client, a client that registered
// none of the three and no translation — draws nothing at all. A
// language-tagged name is drawn even when there is no logo and no link
// (#1329): the page's language picks it, and the untagged name is the
// fallback. A URL that is present and is not https suppresses the whole
// block, the name included: the server never builds that view, and a
// name beside `javascript:` would still be the block.
//
// A `web_` MODULE: it requires `web_localized` (itself a `web_` module)
// and logs nothing — it runs in a browser, and in node where
// `tests/web_surfaces.js` draws it.
// ---------------------------------------------------------------------------

import WebLocalized = require('../common/web_localized');

type Json = any;

/**
 * The client's name, logo and documents on the sign-in surface. A static
 * utility class.
 */
class WebClientDisplay {
  /**
   * Escapes text for HTML, as `Html.esc()` does.
   *
   * @param value - anything
   * @returns the escaped text
   */
  static esc(value: unknown): string {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /**
   * Whether a value is an https URL, which is all the server answers; a
   * view that carried anything else is drawn without it.
   *
   * @param value - the value
   * @returns true for an https URL
   */
  static https(value: unknown): boolean {
    return typeof value === 'string' && /^https:\/\/[^\s"'<>]+$/i.test(value);
  }

  /**
   * The block drawn above a page for its client.
   *
   * @param shown - the view's `clientDisplay`: `name`, `logo`, `policy`,
   *   `tos`
   * @param t - the translator
   * @param ns - the catalog namespace the labels are in: `authn`, or
   *   `consent` on the consent screen, which loads only its own
   * @returns the markup, or '' where there is nothing to show
   */
  static render(shown: Json, t: Json, ns: string): string {
    if (!shown || typeof shown !== 'object') {
      return '';
    }
    const esc = WebClientDisplay.esc;
    // #1329: the page's language, then the untagged member.
    const name = WebLocalized.text(shown.names, t) || String(shown.name || '');
    const policy = WebLocalized.uri(shown.policies, t) || shown.policy;
    const tos = WebLocalized.uri(shown.terms, t) || shown.tos;
    const logoUri = WebLocalized.uri(shown.logos, t) || shown.logo;
    const link = function (id: string, href: string, key: string): string {
      return '<a id="' + id + '" href="' + esc(href) + '" target="_blank" ' +
        'rel="noopener noreferrer" data-sts-leaving="ask">' +
        t.html(ns + '.' + key) + '</a>';
    };
    const links = [
      WebClientDisplay.https(policy)
        ? link('client-policy', policy, 'client.policy') : '',
      WebClientDisplay.https(tos)
        ? link('client-tos', tos, 'client.tos') : ''
    ].filter(Boolean);
    const document = shown.document && typeof shown.document === 'object'
      ? shown.document : null;
    const copied = document &&
      /^(\/[A-Za-z0-9._~-]+)*\/web\/client-logo\/[0-9a-f]{64}$/
        .test(String(document.logo || '')) ? String(document.logo) : '';
    const from = !document ? ''
      : '<p class="app" id="client-host">' +
        t.html(ns + '.client.host', { host: String(document.host || '') }) +
        '</p>' + (document.development
          ? '<p class="app" id="client-development">' +
            t.html(ns + '.client.development') + '</p>'
          : document.reviewed ? ''
          : '<p class="app" id="client-unchecked">' +
            t.html(ns + '.client.unchecked') + '</p>') +
        (document.loopbackOnly
          ? '<p class="app" id="client-loopback">' +
            t.html(ns + '.client.loopback') + '</p>' : '');
    const logo = copied || WebClientDisplay.https(logoUri)
      ? '<img id="client-logo" class="client-logo" src="' +
        esc(copied || logoUri) +
        '" alt="' + esc(name) + '" referrerpolicy="no-referrer">' : '';
    // Present and not https: draw none of the block. Absent: a name with
    // no logo and no link is still the display.
    const carried = function (value: unknown): boolean {
      return value != null && String(value) !== '';
    };
    if (!document && (carried(logoUri) || carried(policy) || carried(tos)) &&
        !logo && !links.length) {
      return '';
    }
    if (!logo && !links.length && !name) {
      return '';
    }
    return '<div class="client-display" id="client-display">' + logo +
      (name ? '<div class="client-name" id="client-name">' + esc(name) +
              '</div>' : '') + from +
      (links.length ? '<div class="client-links">' + links.join(' ') +
                      '</div>' : '') + '</div>';
  }
}

export = WebClientDisplay;
