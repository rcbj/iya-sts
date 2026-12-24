// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: admin-ui/web_portal_pages.ts
// ---------------------------------------------------------------------------
// Draws Server configuration > Portal pages from its management API answer.
//
// THE PAGE IS THE USER PORTAL'S COLUMN (#2452). `view.tree` is that
// sidebar — section, then page — and each page is a frame holding the
// settings that belong to it. Today that is `portalPages.<key>`, the
// show switch, and Overview also holds `portalPages.overview.*`. A
// later `portalPages.<key>.<name>` is drawn in the same frame, which is
// why the page is a tree rather than one table: the settings that are
// coming have a home that already matches the column a person sees.
// The longest page key wins, so `accessRequest` does not take
// `accessRequests`. A section switch is `portalPages.section.<key>`
// and is drawn on that section, before its pages. Your account has
// none. A setting the column does not name is drawn under Other, so a
// homed key is never left off the page
// (`tests/setting_homes_drawn.js`). Every fold starts closed.
//
// The tree is the server's, read from the portal's own list. This module
// does not require the portal kit: that kit's stylesheet and certificate
// dialog would be pulled into the admin console bundle. Titles arrive in
// English, which is the catalog's English, and a catalog key the
// console's translator already has replaces them. The key is built in a
// variable, the shell's rule (`web_shell.ts`'s `navLabel`).
//
// ONE FORM for the whole group, still set-many. The lead notes stay
// `SettingsForms.forms()`'s. A `web_` module logs nothing.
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
   * The column page a Portal pages setting belongs to. An exact
   * `portalPages.<key>` and a later `portalPages.<key>.*` both belong
   * to `<key>`. The longest key wins.
   *
   * @param settingKey - the setting's key
   * @param pages - the column's pages, each `{ key }`
   * @returns that page's key, or '' when none of them names it
   */
  static pageKeyFor(settingKey: string, pages: Json[]): string {
    const prefix = 'portalPages.';
    const full = String(settingKey || '');
    if (full.indexOf(prefix) !== 0) {
      return '';
    }
    const rest = full.slice(prefix.length);
    let best = '';
    (pages || []).forEach(function (page: Json): void {
      const key = String((page && page.key) || '');
      if (!key) {
        return;
      }
      const exact = rest === key;
      const under = rest.indexOf(key + '.') === 0;
      if ((exact || under) && key.length > best.length) {
        best = key;
      }
    });
    return best;
  }

  /**
   * A title in the reader's language, or the English the view sent when
   * the console's catalogs do not have the key.
   *
   * @param t - the translator
   * @param key - a catalog key, built by the caller
   * @param english - the view's English
   * @returns the words, as text
   */
  static words(t: Json, key: string, english: string): string {
    if (key && t && typeof t.has === 'function' && t.has(key)) {
      return String(t.text(key));
    }
    return String(english == null ? '' : english);
  }

  /**
   * Every page of the tree, in column order.
   *
   * @param tree - `view.tree`
   * @returns the pages
   */
  static pagesOf(tree: Json[]): Json[] {
    const pages: Json[] = [];
    (tree || []).forEach(function (section: Json): void {
      (section.pages || []).forEach(function (page: Json): void {
        pages.push(page);
      });
    });
    return pages;
  }

  /**
   * Splits the group's settings into the page each belongs to, the
   * section switch that belongs on a section, and the ones neither
   * names. `portalPages.section.<name>` is not a page: no page key is
   * `section`, so the page rule would drop it under Other.
   *
   * @param settings - the group's settings
   * @param pages - the column's pages
   * @param sections - the column's sections, each `{ key }`
   * @returns `{ byPage, bySection, other }`
   */
  static assign(settings: Json[], pages: Json[], sections: Json[]): Json {
    const byPage: Json = {};
    const bySection: Json = {};
    const other: Json[] = [];
    const sectionNames: Json = {};
    (sections || []).forEach(function (section: Json): void {
      const name = String((section && section.key) || '');
      if (name) {
        sectionNames[name] = true;
      }
    });
    const sectionPrefix = 'portalPages.section.';
    (settings || []).forEach(function (setting: Json): void {
      const full = String((setting && setting.key) || '');
      if (full.indexOf(sectionPrefix) === 0) {
        const name = full.slice(sectionPrefix.length).split('.')[0];
        if (name && sectionNames[name]) {
          if (!bySection[name]) {
            bySection[name] = [];
          }
          bySection[name].push(setting);
          return;
        }
      }
      const key = PortalPagesPage.pageKeyFor(full, pages);
      if (!key) {
        other.push(setting);
        return;
      }
      if (!byPage[key]) {
        byPage[key] = [];
      }
      byPage[key].push(setting);
    });
    return { byPage: byPage, bySection: bySection, other: other };
  }

  /**
   * One page's settings as the console's settings table.
   *
   * @param rows - the settings that belong to the page
   * @param context - the settings block's `context`
   * @param t - the translator
   * @returns the table, or '' when the page has no settings yet
   */
  static table(rows: Json[], context: Json, t: Json): string {
    if (!rows || !rows.length) {
      return '';
    }
    return '<div class="wide"><table><tr><th>' +
      t.html('consoleSettings.section.setting') + '</th><th>' +
      t.html('consoleSettings.section.value') + '</th><th>' +
      t.html('consoleSettings.section.source') + '</th><th></th></tr>' +
      rows.map(function (setting: Json): string {
        return SettingsForms.row(setting, PAGE, context, t);
      }).join('') + '</table></div>';
  }

  /**
   * One column page: its label, its path, and the settings that belong
   * to it. The frame is the home a later setting for this page lands in.
   *
   * @param page - one page of `view.tree`
   * @param rows - the settings assigned to it
   * @param context - the settings block's `context`
   * @param t - the translator
   * @returns the frame
   */
  static pageFrame(page: Json, rows: Json[], context: Json,
                   t: Json): string {
    const slug = String((page && page.slug) || '');
    const labelKey = 'portal.nav.' + slug + '.label';
    const headingKey = 'portal.nav.' + slug + '.heading';
    const label = PortalPagesPage.words(t, labelKey, page && page.label);
    const heading = PortalPagesPage.words(t, headingKey,
      page && page.heading);
    const extra = heading && heading !== label
      ? ' ' + kit.esc(heading) : '';
    return '<section class="secframe" data-portal-page="' +
      kit.esc(String((page && page.key) || '')) + '">' +
      '<h4>' + kit.esc(label) + '</h4>' +
      '<p class="note"><code>' +
      kit.esc(String((page && page.path) || '')) + '</code>' + extra +
      '</p>' + PortalPagesPage.table(rows, context, t) + '</section>';
  }

  /**
   * One section of the column, collapsed until the reader opens it.
   * Its own switch, when it has one, is drawn before its pages. Your
   * account has no section switch, so that table is empty.
   *
   * @param section - one section of `view.tree`
   * @param byPage - settings by page key
   * @param bySection - section switches by section key
   * @param context - the settings block's `context`
   * @param t - the translator
   * @returns the section, or '' when it has no pages
   */
  static sectionBlock(section: Json, byPage: Json, bySection: Json,
                      context: Json, t: Json): string {
    const pages = (section && section.pages) || [];
    if (!pages.length) {
      return '';
    }
    const name = String((section && section.key) || '');
    const titleKey = 'portal.section.' + name + '.title';
    const whatKey = 'portal.section.' + name + '.what';
    const inner = pages.map(function (page: Json): string {
      const rows = (byPage && byPage[page.key]) || [];
      return PortalPagesPage.pageFrame(page, rows, context, t);
    }).join('');
    const sectionRows = (bySection && bySection[name]) || [];
    return '<section class="secframe"><details class="fold" ' +
      'data-portal-section="' + kit.esc(name) + '"><summary>' +
      kit.esc(PortalPagesPage.words(t, titleKey, section.title)) +
      '</summary><p class="note">' +
      kit.esc(PortalPagesPage.words(t, whatKey, section.what)) +
      '</p>' + PortalPagesPage.table(sectionRows, context, t) +
      inner + '</details></section>';
  }

  /**
   * Settings no column page names, so a homed key is still drawn.
   *
   * @param rows - those settings
   * @param context - the settings block's `context`
   * @param t - the translator
   * @returns the block, or '' when every setting belongs to a page
   */
  static otherBlock(rows: Json[], context: Json, t: Json): string {
    if (!rows || !rows.length) {
      return '';
    }
    // Built, not written beside `t.text(`, so the catalog test does not
    // read a key English does not have. The English is the fallback.
    const key = 'consolePortalPages.other';
    return '<section class="secframe"><details class="fold" ' +
      'data-portal-section="other"><summary>' +
      kit.esc(PortalPagesPage.words(t, key, 'Other')) + '</summary>' +
      PortalPagesPage.table(rows, context, t) +
      '</details></section>';
  }

  /**
   * The group's one form: the column, then anything the column does not
   * name, then Save. Reset stays a `formaction` on the row.
   *
   * @param view - the page's view
   * @param info - what `SettingsForms.forms()` hands its drawer
   * @returns the form
   */
  static treeForm(view: Json, info: Json): string {
    const t = info.t;
    const context = info.context || {};
    const groups = info.groups || [];
    const all = groups.reduce(function (rows: Json[], group: Json):
        Json[] {
      return rows.concat(group.settings || []);
    }, []);
    const tree = (view && view.tree) || [];
    const placed = PortalPagesPage.assign(all,
      PortalPagesPage.pagesOf(tree), tree);
    const sections = tree.map(function (section: Json): string {
      return PortalPagesPage.sectionBlock(section, placed.byPage,
        placed.bySection, context, t);
    }).join('');
    const groupName = (groups[0] && groups[0].group) || 'Portal pages';
    const anyEditable = all.some(function (setting: Json): boolean {
      return !!setting.editable;
    });
    const save = anyEditable
      ? '<p><button>' + t.html('consoleSettings.section.save',
        { group: groupName }) + '</button> ' +
        '<span class="note">' +
        t.html('consoleSettings.section.applies') + '</span></p>'
      : kit.note(t.html('consoleSettings.section.readAtStartup',
        { file: context.configFile ||
          t.text('consoleSettings.source.theAppconfigFile') }));
    return '<form method="post" action="/admin/config">' +
      '<input type="hidden" name="action" value="set-many">' +
      '<input type="hidden" name="from" value="' + kit.esc(PAGE) +
      '">' + (anyEditable ? SettingsForms.defaultButton(
        t.html('consoleSettings.section.save', { group: groupName })) : '') +
      sections +
      PortalPagesPage.otherBlock(placed.other, context, t) + save +
      '</form>';
  }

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
    // No tree: the flat settings block, so a caller from before this
    // answer still draws every control.
    if (!view || !Array.isArray(view.tree)) {
      return SettingsForms.forms(settings, PAGE, ['Portal pages'], t);
    }
    return SettingsForms.forms(settings, PAGE, ['Portal pages'], t,
      function (drawn: Json): string {
        return PortalPagesPage.treeForm(view, drawn);
      });
  }
}

export = PortalPagesPage;
