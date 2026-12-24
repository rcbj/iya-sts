// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_config.ts
//
// ---------------------------------------------------------------------------
// SERVER CONFIGURATION → CONFIGURATION, DRAWN FROM ITS VIEW ALONE (#446,
// 2026-10-05).
//
// Draws Configuration from the answer of `GET /admin-api/config`: where every
// group of settings is drawn, and the form for the rows that belong to no
// protocol.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// It was drawn inside the route of `/admin/config` in `admin-ui/admin.ts`,
// which still draws the page until the console's cutover by calling this with
// its view passed through JSON.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import SettingsForms = require('./web_settings');

// How many settings the finder lists; the rest are counted.
const FOUND_SHOWN = 20;

/**
 * Draws Configuration from the answer of `GET /admin-api/config`: where every
 * group of settings is drawn, and the form for the rows that belong to no
 * protocol.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class ConfigPage {
  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer of the page's management API operation
   * @returns the body as HTML
   */
  static body(ctx, json) {
    // The page's words are its catalog's (#539); what the view answered —
    // the settings, the problems, the file names — is drawn as it came.
    const t = ctx.t;
    const snapshot = json;
    // What the settings block says about this process: the appconfig file
    // and whether an override is written down.
    const stored = (json.settings && json.settings.context) || {};
    const overridden = snapshot.overridden.length;
    const own = snapshot.realmSettings || [];
    // What this page still edits: the groups with no protocol to belong to
    // (`Global`, `Key material`, `Web security`). Asked for by path rather
    // than by name, like every other page, so that moving one somewhere else
    // one day is a row in SETTING_HOMES and not an edit here.
    const mine = json.settings.groups;
    const mineCount = mine.reduce(function (n, group) {
      return n + group.settings.length;
    }, 0);

    // The problem banner stays English: it reports a fault (#539's rule
    // that every error is English), and its items are the view's.
    const inner = ConfigPage.finder(t) + (json.homeProblems.length
        ? '<div class="err"><strong>Some settings are not on any ' +
          'page.</strong><ul>' +
          json.homeProblems.map(function (problem) {
            return '<li>' + kit.esc(problem) + '</li>';
          }).join('') + '</ul>This is reported rather than hidden, in the ' +
          'same spirit as <a href="/admin/sts-metadata">Service ' +
          'metadata</a> naming a route nobody described: a setting that ' +
          'exists and appears nowhere is worse than one that is missing, ' +
          'because the service still reads it.</div>'
        : '') +

      kit.note(t.html('consoleConfig.everySettingLives',
                      { mine: String(mineCount),
                        total: String(snapshot.settingCount) })) +

      // The two file names are paths, which carry no apostrophe, so the
      // catalog's escaping draws them exactly as kit.esc() did.
      kit.note(t.html('consoleConfig.fourPlaces',
                      { configFile: snapshot.configFile || '(none)',
                        defaultsFile: snapshot.defaultsFile })) +

      kit.note(t.html('consoleConfig.noFifthPlace')) +

      // Worded from the block's own `context` (rcbj, 2026-10-07): this
      // said "in memory and gone on restart" unconditionally, which has been
      // wrong on every persistent store since 2026-08-27.
      (SettingsForms.keeps(stored)
        ? '<div class="ok">' + t.html('consoleConfig.survives') + ' ' +
          SettingsForms.durability(stored, t) + ' ' +
          t.html('consoleConfig.fileLeftAlone') + '</div>'
        : kit.warn(t.html('consoleConfig.inMemory') + ' ' +
          SettingsForms.durability(stored, t))) +

      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): this section,
      // before the first tab, stays on Metadata; the index tab's content
      // after its heading.
      kit.frame('<h2>' + t.html('consoleConfig.settingsHeading',
                      { total: String(snapshot.settingCount),
                        editable: String(snapshot.editableCount) }) +
      '</h2>' +

      // A realm's own values are reset row by row: some of them are what the
      // realm was created with, and one button would clear those too.
      (stored.inRealm
        ? (own.length
          ? '<div class="ok">' + t.html('consoleConfig.realmSettings',
            { n: String(own.length) }) + ' ' + kit.codeList(own) + '</div>'
          : kit.note(t.html('consoleConfig.realmSettingsNone')))
        : (overridden
        ? '<div class="ok">' +
          t.html('consoleConfig.overridesInForce',
                 { n: String(overridden) }) + ' ' +
          kit.codeList(snapshot.overridden) + '. ' +
          '<form method="post" action="/admin/config" ' +
          'class="inline"><input type="hidden" name="action" ' +
          'value="reset-all"><button class="secondary">' +
          t.html('consoleConfig.resetAll') + '</button></form></div>'
        : kit.note(t.html('consoleConfig.noOverrides'))) +
        kit.note(t.html('consoleConfig.resetAllHere')))) +

      // THE INDEX AND THE GLOBAL SETTINGS ARE TABS (2026-10-12); what is
      // overridden, and where a value survives, are Metadata.
      '<h2 data-tab="index">' + t.html('consoleConfig.whereEdited') +
      '</h2>' +
      kit.frame(kit.note(t.html('consoleConfig.wholeTable')) +
      '<div class="wide"><table><thead><tr><th>' +
      t.html('consoleConfig.thGroup') +
      '</th><th class="num">' + t.html('consoleConfig.thSettings') +
      '</th>' +
      '<th class="num">' + t.html('consoleConfig.thRestartOnly') +
      '</th><th class="num">' + t.html('consoleConfig.thOverridden') +
      '</th>' +
      '<th>' + t.html('consoleConfig.thPage') + '</th></tr></thead><tbody>' +
      snapshot.groups.map(function (group) {
        return ConfigPage.configHomeRow(group, json.homes, t, stored);
      }).join('') +
      '</tbody></table></div>') +

      // EACH GROUP IS A TAB (#3256, rcbj, 2026-12-24): two hundred settings
      // in one column was the page nobody found anything on. The tab that
      // held them all is still an address.
      mine.map(function (group, n) {
        const tab = SettingsForms.groupTab(json.settings, '/admin/config',
                                           group.group, t);
        const at = tab.indexOf('</h2>') + '</h2>'.length;
        return n === 0
          ? tab.slice(0, at) + '<span id="config-tab-settings"></span>' +
            tab.slice(at) : tab;
      }).join('') +

      '<div data-metadata>' + kit.note(t.html('consoleConfig.overJson')) +
      '</div>';

    return inner;
  }

  // FINDING A SETTING (#3256). Above the tabs, over the WHOLE table: most
  // groups are on another page, and a closed tab is not searched by the
  // browser's own find. The results are drawn by `wireFinder()`.
  /**
   * Draws the box that finds a setting.
   *
   * @param t - the page's translator
   * @returns the box, its status line and its empty list
   */
  static finder(t): string {
    return '<div class="cfg-find" data-before-tabs="1"><label ' +
      'for="config-find">' + t.html('consoleConfig.find') + '</label> ' +
      '<input type="search" id="config-find" autocomplete="off" size="40" ' +
      'aria-describedby="config-find-status">' +
      '<p class="note" id="config-find-status" role="status"></p>' +
      '<ul id="config-find-results"></ul></div>';
  }

  /**
   * Where a group is edited: its tab here, or its own page.
   *
   * @param path - the page that draws the group
   * @param group - the group's name
   * @returns the address
   */
  static homeOf(path: string, group: string): string {
    return path === '/admin/config'
      ? '#config-tab-' + SettingsForms.tabOf(group) : path;
  }

  /**
   * The settings that hold every word typed, in their key, their label or
   * their description; one whose key or label holds them comes first.
   *
   * @param json - the page's view (`groups`, `homes`)
   * @param typed - what was typed
   * @returns `{ key, label, group, page, href }` for each
   */
  static matches(json, typed: string): any[] {
    const words = String(typed || '').toLowerCase().split(/\s+/)
      .filter(Boolean);
    const holds = function (text: string): boolean {
      return words.every(function (word) {
        return text.toLowerCase().indexOf(word) >= 0;
      });
    };
    const named: any[] = [];
    const described: any[] = [];
    if (!words.length) {
      return named;
    }
    (json.groups || []).forEach(function (group) {
      const home = (json.homes || []).filter(function (one) {
        return one.group === group.group;
      })[0];
      if (!home || !home.pages.length) {
        return;
      }
      group.settings.forEach(function (setting) {
        const name = setting.key + ' ' + (setting.label || '');
        const list = holds(name) ? named
          : holds(name + ' ' + (setting.description || '')) ? described
          : null;
        if (list) {
          const anchor = '#cfg-' + setting.key.replace(/\./g, '-');
          list.push({ key: setting.key, label: setting.label || '',
            group: group.group, page: home.labels[0],
            href: (home.pages[0] === '/admin/config' ? '' : home.pages[0]) +
              anchor });
        }
      });
    });
    return named.concat(described);
  }

  // Text and attributes only: what is typed is never markup.
  /**
   * Wires the box: the settings found, listed as links.
   *
   * @param doc - the document
   * @param json - the page's view
   * @param t - the page's translator
   * @param prefix - the realm's path, before a console path
   * @returns nothing
   */
  static wireFinder(doc, json, t, prefix: string): void {
    const box = doc && typeof doc.getElementById === 'function'
      ? doc.getElementById('config-find') : null;
    const list = box ? doc.getElementById('config-find-results') : null;
    const status = box ? doc.getElementById('config-find-status') : null;
    if (!box || !list || !status) {
      return;
    }
    box.addEventListener('input', function () {
      const found = ConfigPage.matches(json, box.value);
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      found.slice(0, FOUND_SHOWN).forEach(function (one) {
        const item = doc.createElement('li');
        const link = doc.createElement('a');
        link.setAttribute('href', one.href.charAt(0) === '#' ? one.href
          : prefix + one.href);
        link.textContent = one.key;
        const about = doc.createElement('span');
        about.className = 'note';
        about.textContent = ' ' + one.label + ' (' + one.page +
          (one.page === one.group ? '' : ', ' + one.group) + ')';
        item.appendChild(link);
        item.appendChild(about);
        list.appendChild(item);
      });
      status.textContent = String(box.value).trim() === '' ? ''
        : found.length > FOUND_SHOWN
        ? t.text('consoleConfig.foundMore', { n: String(found.length),
          shown: String(FOUND_SHOWN) })
        : t.text('consoleConfig.found', { n: String(found.length) });
    });
  }

  // ONE ROW OF THE INDEX: a group, its size, what is overridden in it, and the
  // page that edits it. Built from `config.groups()` and SETTING_HOMES
  // together, which is what makes a group with no home visible here rather than
  // merely absent — see checkSettingHomes(), whose findings the page prints
  // above this table.
  /**
   * Draws one settings group's row of the configuration index: its size,
   * how many are fixed and overridden, and the pages that edit it.
   *
   * A group with no SETTING_HOMES row is drawn as homeless, in red.
   *
   * @param group - the group, as `config.groups()` describes it
   * @param homes - the view's `homes`: each group's pages and labels
   * @param t - the page's translator
   * @param context - the settings block's `context`
   * @returns the row as HTML
   */
  static configHomeRow(group, homes, t, context) {
    // Where the group is drawn, from the view's `homes` (#446): a page
    // drawn in a browser has no SETTING_HOMES to look in.
    const row = (homes || []).filter(function (one) {
      return one.group === group.group;
    })[0];
    const overridden = group.settings.filter(function (setting) {
      return SettingsForms.setHere(setting, context);
    }).length;
    const fixed = group.settings.filter(function (setting) {
      return !setting.editable;
    }).length;
    const where = row
      ? row.pages.map(function (path, n) {
          return '<a href="' + kit.esc(ConfigPage.homeOf(path, group.group)) +
                 '">' +
                 kit.esc(row.labels[n]) + '</a>';
        }).join(t.html('consoleConfig.pagesAnd'))
      // A group with no home is a fault, and a fault is worded in English.
      : '<span class="state-invalid">nowhere — this group has no row in ' +
        'SETTING_HOMES, so nothing draws it</span>';
    return '<tr><td>' + kit.esc(group.group) + '</td>' +
      '<td class="num">' + group.settings.length + '</td>' +
      '<td class="num">' + (fixed || '') + '</td>' +
      '<td class="num">' + (overridden || '') + '</td>' +
      '<td>' + where + '</td></tr>';
  }
}

export = ConfigPage;
