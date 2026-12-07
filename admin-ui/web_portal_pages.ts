// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: admin-ui/web_portal_pages.ts
// ---------------------------------------------------------------------------
// Draws Server configuration > Portal pages from its management API answer.
// The settings' own descriptions say what off does. A `web_` module logs
// nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import SettingsForms = require('./web_settings');

type Json = any;

const PAGE = '/admin/portal-pages';

/**
 * Draws Portal pages. A static utility class; it holds no state.
 */
class PortalPagesPage {
  /**
   * Draws the page's body from its view.
   *
   * @param view - the answer of `GET /admin-api/portal-pages`
   * @param ctx - the render context; the server's own drawing passes none
   * @returns the body as HTML
   */
  static render(view: Json, ctx?: Json): string {
    const context = ctx || kit.context();
    const t = context.t;
    const settings = (view && view.settings) || { groups: [] };
    return SettingsForms.forms(settings, PAGE, ['Portal pages'], t);
  }
}

export = PortalPagesPage;
