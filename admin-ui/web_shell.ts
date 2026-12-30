// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_shell.ts
//
// ---------------------------------------------------------------------------
// THE CONSOLE'S SHELL, DRAWN FROM ITS VIEW ALONE (#446, 2026-10-05).
//
// Every console page is a body inside one frame: the sidebar (the brand, the
// trust realm chooser, the sections this reader may see), the head row (the
// title, the refresh link, the account menu), the trail, the gate's banner,
// a realm's retirement banner, and the foot (what is persisted, the build,
// what this process runs as). `AdminConsole.page()` drew it while it read
// the realms, the gate and the process; here it is drawn from the console's
// SHELL ANSWER (`AdminConsole.shellJson()`), which the static console
// fetches once and the server-rendered console builds per request.
//
// What depends on the page being drawn is `page`: its title, the path that
// marks the nav, the drill-down's way up, the body, and the realm-relative
// path and query it was asked with (the refresh link and the realm chooser
// carry it).
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import DashboardPage = require('./web_dashboard');
import WebAccounts = require('../common/web_accounts');
import DocLinks = require('../common/web_doc_links');
import WebNavSections = require('../common/web_nav_sections');

type Json = any;

/**
 * Draws the console's frame around a page's body.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class WebShell {
  // The constants the frame draws with, owned here since #446 and read by
  // the console's routes from here.
  static readonly ACTIVE_NAV_FOCUS = ' tabindex="-1" autofocus';
  static readonly MAX_CRUMB = 44;
  static readonly REALM_SWITCH_PATH = '/admin/realm-switch';
  static readonly SIGNOUT_PATH = '/admin/signout';
  // The account menu's list of the browser's other accounts (#561), drawn
  // again in place when another tab changes them.
  static readonly ACCOUNTS_ID = 'sts-account-switch';
  // The `name` every sidebar section's `<details>` shares, which makes them
  // one exclusive group: opening one closes the other (#750, navBar()).
  static readonly NAV_GROUP = 'sts-console-nav';

  /**
   * How the footer's sentence about a restart ends: with what this process
   * keeps of what it issues, and of the keys it signs with. Issued records
   * without the keys are several processes sharing them under a key of this
   * run alone, and nothing of that is read back after a restart.
   *
   * @param kept - the shell's `persistence`
   * @returns the message's id
   */
  static keptAfter(kept: Json): string {
    const keys = kept.keepsSigningKeys === true;
    return !keys ? 'console.shell.persisted.after'
      : kept.keepsIssued === true ? 'console.shell.persisted.afterIssued'
        : 'console.shell.persisted.afterKeys';
  }

  /**
   * Draws a page's body inside the console's frame: the sidebar, the head
   * row, the trail, the banners, the body and the foot.
   *
   * @param shell - the console's shell answer (`AdminConsole.shellJson()`)
   * @param page - `title`, `active` (the path that marks the nav), `up` (a
   *   drill-down's way up, or null), `inner` (the body), `path` (the
   *   realm-relative path and query the page was asked with) and, optional,
   *   `openSection` (the one sidebar section drawn open, #750)
   * @returns the frame and the body, as the document's `<body>` content
   */
  static frame(shell: Json, page: Json): string {
    // THE FRAME'S TRANSLATOR (#539 phase 5) is the page's: the runtime
    // hands its own in `page.t`, and a caller that hands none (a test, the
    // node half of the bundle check) gets the default, English in node.
    const t = (page && page.t) || kit.context().t;
    return '<div class="shell">' +
    WebShell.sideColumn(shell, page, t) +
    '<div class="main"><div class="card">' +
    // THE HEAD ROW: the page's title, and the controls that are on every page
    // of this console. See refreshLink() for why it is a link, and userMenu()
    // for why the second one is a <details> and not a script. Two controls
    // rather than one, so they are grouped: `.pagehead` is a space-between
    // row and a bare second child would push the first away from the heading
    // rather than sitting beside it.
    '<div class="pagehead"><h1>' + kit.esc(page.title) + '</h1>' +
      '<div class="pagetools">' + WebShell.refreshLink(shell, page, t) +
      WebShell.userMenu(shell, t, page) +
      // THE LANGUAGE CHOOSER (#539 phase 5), last of the page's tools.
      (page.t ? kit.languageChooser(page.t, shell.locale) : '') +
      '</div></div>' +
    // THE OPEN TAB PATH (rcbj 2026-11-15): the runtime hands the tabs
    // open in `page.inner` (`page.tabs`, WebShell.openTabs()) and the
    // page's own address (`page.self`), so the trail names them.
    WebShell.trailBar(page.active, page.up, page.title,
                      shell.navLabels, t, page.tabs, page.self) +
    // A tabbed body carries the link inside each leaf panel (#895). An
    // untabbed page has nowhere else to put it, so it sits under the trail,
    // above the banners, on every such page.
    (DocLinks.holdsTabs(page.inner) ? ''
      : DocLinks.consoleHtml(DocLinks.forConsolePage(page.active), t)) +
    WebShell.gateBanner(shell, t) +
    WebShell.retiringBanner(shell, t) +
    WebShell.withDerivedTips(page.inner) +
    '<div class="meta">' +
    // The one sentence drawn at the foot of EVERY page in this console, which
    // is why it is the sentence most worth keeping true: `keptAfter()`.
    //
    // Each sentence is split around its link (#539): a message carries no
    // `<a href>`, so the words either side are messages and the link is
    // drawn here.
    '<div>' + (shell.persistence.enabled
      ? t.html('console.shell.persisted.before') + '<a ' +
        'href="/admin/persistence">persistence.mode=' +
        kit.esc(shell.persistence.mode) + '</a>' +
        t.html(WebShell.keptAfter(shell.persistence))
      : t.html('console.shell.memory.before') +
        '<a href="/admin/persistence">' +
        t.html('console.shell.memory.link') + '</a>' +
        t.html('console.shell.memory.after')) + '</div><div>' +
    t.html('console.shell.json') + '</div>' +
    // WHICH BUILD OF THIS SERVICE YOU ARE LOOKING AT is the page footer's
    // (rcbj, 2026-11-14): `common/web_footer.ts` draws the version under
    // every page with the build line — release, build instant, commit,
    // stamped or not — as its tooltip, so the version line that stood here
    // was the version said twice. `shell.version` is still in the shell's
    // answer, which machines read.
    // AND WHAT THIS PROCESS IS RUNNING AS — dispatch or single process, the
    // mode, the store and the secret stores. See runtimeFooter().
    WebShell.runtimeFooter(shell, t) +
    // FOUR closing divs now, not two: the .meta block, the .card it is
    // inside, the .main column that holds the card and the .shell that holds
    // the two columns. Getting this wrong leaves a document that renders and
    // does not parse, which is the kind of thing only a parser notices — and
    // with a flex layout it is worse than that, because one missing tag nests
    // the next page's sidebar inside the last one's card and the failure
    // looks like a CSS bug.
    '</div></div></div></div>';
  }

  // A NAV LABEL, A SECTION'S OR A GROUP'S TITLE IN THE READER'S LANGUAGE
  // (#539 phase 5). The server sends them in English (`shellJson()`), so the
  // console looks each up by a key derived from the path or the title, and
  // draws the server's English where no catalog has the key — a page added
  // to the server's table is drawn, in English, before anybody translates
  // it. The key is built in a variable, never written as a literal beside
  // `t.text(`, which the catalog test would read as a key of its own.
  /**
   * The key part a console path or a title is looked up by: `/admin/xacml/
   * policies` is `xacml-policies`, `/admin` is `home`, `Cert issuance` is
   * `cert-issuance`.
   *
   * @param text - a console path or a title
   * @returns the slug
   */
  static slugOf(text: string): string {
    const slug = String(text || '').replace(/^\/admin(\/|$)/, '')
      .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    return slug || 'home';
  }

  /**
   * A console page's nav label in the reader's language.
   *
   * @param t - the translator
   * @param path - the page's console path
   * @param english - the server's label
   * @returns the label, as text
   */
  static navLabel(t: Json, path: string, english: string): string {
    const key = 'console.nav.' + WebShell.slugOf(path);
    return t.has(key) ? t.text(key) : String(english == null ? '' : english);
  }

  /**
   * A section's or a group's title in the reader's language.
   *
   * @param t - the translator
   * @param kind - `section` or `group`
   * @param english - the server's title
   * @returns the title, as text
   */
  static sectionTitle(t: Json, kind: string, english: string): string {
    const key = 'console.' + kind + '.' + WebShell.slugOf(english);
    return t.has(key) ? t.text(key) : String(english == null ? '' : english);
  }

  // The banner on every page while the gate is off: a warning, since then
  // nothing here checks a credential.
  /**
   * Draws the banner shown while the console's gate is off.
   *
   * @param t - optional; the translator, the default when left out
   * @returns the banner as HTML
   */
  static openBanner(t?: Json): string {
    t = t || kit.context().t;
    return kit.warn(t.html('console.shell.open.text') +
      '<a href="/admin/rbac">' + t.html('console.shell.adminRoles') + '</a>' +
      t.html('console.shell.open.after'));
  }

  // ---------------------------------------------------------------------------
  // THE SIDEBAR COLUMN, AND WHO GETS ONE (2026-09-10).
  //
  // **IT IS DRAWN ONLY FOR A READER WHO CAN REACH SOMETHING IN IT**, which is
  // the same test `signOutControl()` above applies to its own button, read one
  // step further. Every row of that nav is a console page behind the gate: with
  // the gate ON and no session, every one of them answers a redirect to the
  // sign-in screen, so the column is forty links that all go to one place.
  //
  // **THE PAGE THAT FOUND IT IS THE SIGN-OUT PAGE.** `POST /admin/signout`
  // draws its confirmation through `page()` with the gate state read again —
  // which is right, and is what takes the Sign out button out of the corner —
  // and left the whole navigation column standing beside a page whose subject
  // is that the session it navigates with has ended. The realm switcher went
  // with it, and that one is worse than the links: it is a FORM, so using it
  // posted to a console that no longer had a session for it.
  //
  // TWO STATES GET THE COLUMN AND WHAT DECIDES IT IS THE GATE, NOT THE SESSION.
  // A service with the gate off has no session either and every page in that
  // nav is reachable, so `enforced` is what the test reads first and `session`
  // only decides it when the gate is on. A caller that passes no gate state at
  // all (the query refusal further down this file) is treated as the ordinary
  // case, because that page is drawn AFTER the gate has let the request
  // through.
  //
  // WHAT REPLACES IT IS NOTHING. `.main` is `flex:1 1 32rem`, so the card takes
  // the width the column was holding. A column emptied of its nav and keeping
  // its two brand lines would be an inch of white space with nothing in it —
  // and what those lines say is which REALM the pages are about, which is a
  // sentence about pages that are not there.
  // ---------------------------------------------------------------------------
  /**
   * Draws the sidebar: the realm being shown and the navigation.
   *
   * @param active - the path of the page being drawn
   * @param up - upTo()'s answer on a drill-down, or nothing
   * @param req - the request
   * @param gate - the gate state
   * @returns the `<aside>` as HTML; empty when the gate is on and nobody is
   *   signed in
   */
  static sideColumn(shell, page, t) {
    const gate = shell.gate;
    if (gate && gate.enforced && !gate.session) {
      return '';
    }
    const html =
        '<aside class="side">' +
        '<p class="brand">Iya-STS admin</p>' +
        // WHAT THIS SERVICE IS AND WHICH REALM YOU ARE IN, rather than the
        // WS-Trust issuer identifier that used to be here.
        //
        // That identifier was `wstrust.issuer`, and it was never the name of
        // this service — it was what ONE of the sixteen protocol families put
        // in an <Issuer> element (since #523 every family's is one name, the
        // realm's OAuth issuer, which the title below carries). In the corner of a console whose other
        // fifteen families never mention it, it read as the service's identity
        // and is not; and it is the one line on the page that is drawn before
        // the reader knows what the page is about, so it should say something
        // true of the whole of it.
        //
        // THE REALM IS THE THING WORTH SAYING THERE. Every page in this console
        // shows exactly one realm, `/admin/config` WRITES the one it is read
        // in, and a realm is a whole logical copy of this service — so "which
        // one am I looking at" is the question a reader most needs answered
        // before they act. The switcher below says it too, but only when a
        // realm has been DEFINED: it is absent in the ordinary case, which is
        // precisely the case where the corner was saying nothing useful at all.
        //
        // THE ISSUER IDENTIFIER IS NOT IN THIS SHELL AT ALL ANY MORE, and that
        // is the second half of one decision rather than a later reversal of
        // it. It came out of this corner on 2026-08-24 into the line under the
        // heading, and off the shell entirely on 2026-08-25, for the reason
        // above read once more: a name that ONE of sixteen protocol families
        // uses, repeated at the top of every page in the console, reads as the
        // service's identity on all of them and means something on the handful
        // about WS-Trust.
        //
        // NOTHING IS LOST, and here is where each half of it went. It is on
        // `/admin/sts-metadata`, the one page whose subject is what this
        // service IS; it is on `/admin/config` under WS-Trust, which is where
        // it is SET; and it is in this line's tooltip, because somebody who had
        // learnt to read it off the shell should find it where they look rather
        // than have to hunt.
        '<p class="brandsub" title="' +
          // SPLIT AROUND `<Issuer>` (#539): a message carries no element
          // but the four inline ones, and `t.text()` strips anything shaped
          // like a tag — a parameter included — so the element name is
          // drawn here, between the two halves, and the whole escaped once.
          kit.esc(t.text('console.shell.brandTip', {
            name: shell.realm.name, id: shell.realm.id,
            issuer: shell.wsTrustIssuer }) + '<Issuer>' +
            t.text('console.shell.brandTip.after')) +
          '">Iya-STS &middot; ' + kit.esc(shell.realm.name) + '</p>' +
        // ABOVE THE NAV, not inside it. The nav scrolls on its own and the
        // open section is centred in it, so a chooser that was the nav's
        // first child sat above the visible part of the column. A realm
        // administrator used to be drawn none at all — their token
        // administers one realm — which left a console with no pages and
        // no way to open another. The form is the same one; what a realm
        // administrator's press does is the runtime's (`leaveToRealm`).
        WebShell.realmChooser(shell, page, t) +
        WebShell.navBar(shell, page, t) +
        '</aside>';
    return html;
  }

  // `up` is set on a drill-down — a page reached from a link on one of the
  // sections below rather than one of the sections itself — and what it changes
  // is the ACTIVE TAB.
  //
  // That tab was drawn as plain text on every page whose `active` matched, and
  // `active` is the section's path on the list page and on every page
  // underneath it alike. So on a drill-down the one control that pointed at the
  // list was the one control this shell had turned off, and the only way back
  // from /admin/applications?application=x was the browser's own Back button or
  // a link at the foot of a long page. On a drill-down the tab is a LINK: still
  // bold, because the reader is inside that section, and underlined so that
  // "the section you are in" cannot be read as "not clickable".
  //
  // It is one `<nav>` holding one `<details>` per section, its `<summary>`
  // the heading and its `<ul>` the pages. The heading is NOT a link, for the
  // reason the section is not a crumb: there is no page behind it; what it
  // does is open and close the section.
  //
  // ONE SECTION IS OPEN AT A TIME (#750, rcbj: "Only one section of the list
  // should be open at a time"). The list was five sections and some eighty
  // links, and the page somebody came for was a scroll away. A fresh load
  // opens the section that holds the page; after that a section stays as
  // the reader left it. So:
  //
  //   * `page.openSection` is the ONE section drawn open. On a fresh load the
  //     runtime has no choice yet, so its first drawing passes the section
  //     that holds the page: a reload of a page already open shows that
  //     section's list open. After that it is what the reader opened or
  //     closed (`onNavToggle()`), and a section stays as they left it while
  //     they move from page to page. The shell still opens only the key it
  //     is handed; a caller that names none draws every section closed.
  //   * The one-open rule is the browser's: every section's `<details>`
  //     carries the same `name`, which makes them an exclusive group with no
  //     script. A browser that predates `name` gets the same rule from
  //     `onNavToggle()`, which closes the others itself.
  //   * `<summary>` is the control, so a keyboard reaches it and a screen
  //     reader announces it expanded or collapsed with no ARIA written here.
  //
  // The section containing the page being drawn is still MARKED (`current`,
  // a rule down its left and the heading in the brand colour) whether or not
  // it is open, so a reader who arrived on a deep link can see where they
  // are without opening every section; the page's own entry inside it keeps
  // its marker too.
  //
  // A GROUP inside a section is drawn as an `<li>` holding a heading and a
  // `<ul>` of its own, rather than as a second `<ul>` beside the first: a group
  // belongs INSIDE the section's list — it is three of that list's items said
  // together — and a sibling list would tell a screen reader the section ended
  // where the group began. Its heading is plain text for the same reason the
  // section's is, and the marker on the group holding the current page is a
  // rule down the left like the section's, one level in.
  /**
   * Draws the console's navigation: every section this reader may see.
   *
   * The realm chooser is drawn above the nav. A reader with no section
   * gets no nav card. Every section is drawn closed but
   * `page.openSection`'s (#750).
   *
   * @param shell - the console's shell answer
   * @param page - the page being drawn: `active`, `up`, `path` and, where
   *   the reader opened one, `openSection` (a section's `data-section` key)
   * @param t - the translator
   * @returns the `<nav>` as HTML, or '' when there is nothing to list
   */
  static navBar(shell, page, t) {
    const active = page.active;
    const up = page.up;
    const sections = shell.sections.map(function (section) {
        const inThisSection = WebShell.sectionPages(section)
          .filter(function (item) {
          return item.path === active;
        }).length > 0;
        const links = section.items.map(function (item) {
          return WebShell.navItem(item, active, up, t);
        }).join('');
        const key = WebShell.slugOf(section.title);
        // The title in the reader's language; `what` is the server's prose
        // and is drawn as it came. The `<details>` is the portal's too
        // (`common/web_nav_sections.ts`, #1229).
        return WebNavSections.section({
          group: WebShell.NAV_GROUP, key: key, current: inThisSection,
          open: page.openSection === key, what: section.what,
          title: kit.esc(WebShell.sectionTitle(t, 'section', section.title)),
          items: links });
      }).join('');
    if (!sections) {
      return '';
    }
    return '<nav aria-label="' +
      kit.esc(t.text('console.shell.navAria')) + '">' + sections + '</nav>';
  }

  // One row of a section's list: a page, or a group holding pages.
  /**
   * Draws one row of a section's list: a page, or a group holding pages.
   *
   * @param item - the row
   * @param active - the path of the page being drawn
   * @param up - upTo()'s answer on a drill-down, or nothing
   * @param t - optional; the translator, the default when left out
   * @returns the `<li>` as HTML
   */
  static navItem(item, active, up, t?) {
    t = t || kit.context().t;
    if (!DashboardPage.isNavGroup(item)) {
      return WebShell.navLink(item, active, up, t);
    }
    const open = WebShell.groupPages(item.items).filter(function (page) {
      return page.path === active;
    }).length > 0;
    // A row of a group may itself be a group (Cert issuance › SPIFFE), so
    // each row is drawn by this method again rather than by navLink().
    const html = '<li class="navgrp' + (open ? ' open' : '') + '">' +
      '<p class="navsub" title="' + kit.esc(item.what) + '">' +
      kit.esc(WebShell.sectionTitle(t, 'group', item.title)) +
      '</p><ul>' + item.items.map(function (row) {
        return WebShell.navItem(row, active, up, t);
      }).join('') + '</ul></li>';
    return html;
  }

  /**
   * Draws one page's nav entry.
   *
   * The active page is plain text, or a link back up on a drill-down.
   *
   * @param item - the page's NAV row
   * @param active - the path of the page being drawn
   * @param up - upTo()'s answer on a drill-down, or nothing
   * @param t - optional; the translator, the default when left out
   * @returns the `<li>` as HTML
   */
  static navLink(item, active, up, t?) {
    t = t || kit.context().t;
    const label = WebShell.navLabel(t, item.path, item.label);
    if (item.path === active) {
      if (up) {
        return '<li><a class="here" href="' + kit.esc(up.href) + '"' +
               ' title="' + kit.esc(t.text('console.shell.backTo', {
                 label: WebShell.navLabel(t, active, up.label) })) + '"' +
               // A drill-down's active item IS a link, so it is already in the
               // tab order and must stay there — only the autofocus is added.
               ' autofocus>' + kit.esc(label) + '</a></li>';
      }
      return '<li><span class="here"' + WebShell.ACTIVE_NAV_FOCUS +
             ' aria-current="page">' + kit.esc(label) + '</span></li>';
    }
    return '<li><a href="' + kit.esc(item.path) + '">' + kit.esc(label) +
           '</a></li>';
  }

  // The pages in a list of rows, in order, every group at every depth
  // flattened into it. The one walk `sectionPages()`, the sidebar's open
  // state and the guide share, so none of them can stop a level short.
  /**
   * Lists the pages in a list of section rows, groups flattened at any depth.
   *
   * @param items - a section's or a group's `items`
   * @returns the pages, in sidebar order
   */
  static groupPages(items) {
    const pages = [];
    items.forEach(function (item) {
      if (DashboardPage.isNavGroup(item)) {
        WebShell.groupPages(item.items).forEach(function (page) {
          pages.push(page);
        });
        return;
      }
      pages.push(item);
    });
    return pages;
  }

  // Every PAGE in one section, in sidebar order, with a group's pages spliced
  // in where the group sits — and a group inside a group spliced in the same
  // way (Cert issuance › SPIFFE, 2026-10-01). See the note above SECTIONS.
  /**
   * Lists every page in one section, in sidebar order, groups flattened.
   *
   * @param section - a row of SECTIONS
   * @returns the section's pages
   */
  static sectionPages(section) {
    const pages = WebShell.groupPages(section.items);
    return pages;
  }

  // The section a page lives in, as `navBar()` keys it. A fresh load has
  // nothing the reader opened, and the section that holds the page is the
  // one the list should show open.
  /**
   * The sidebar section that holds a page, by its `data-section` key.
   *
   * @param sections - the shell answer's sections
   * @param active - the path of the page being drawn
   * @returns that section's key, or '' when the page is in none
   */
  static sectionKeyOf(sections: Json, active: string): string {
    const list = sections || [];
    for (let i = 0; i < list.length; i++) {
      const pages = WebShell.sectionPages(list[i]);
      for (let p = 0; p < pages.length; p++) {
        if (pages[p].path === active) {
          return WebShell.slugOf(list[i].title);
        }
      }
    }
    return '';
  }

  /**
   * Draws the trust realm switcher, a GET form to the realm switch route.
   *
   * @param req - the request
   * @returns the form as HTML; empty when no realm is defined
   */
  static realmChooser(shell, page, t) {
    if (!shell.realms || shell.realms.length < 2) {
      return '';
    }
    const currentId = shell.realm.id;
    const options = shell.realms.map(function (realm) {
      return '<option value="' + kit.esc(realm.id) + '"' +
        (realm.id === currentId ? ' selected' : '') + '>' +
        kit.esc(realm.name) + '</option>';
    }).join('');
    return '<form class="realmpick" method="get" action="' +
      kit.esc(shell.realmRoot + WebShell.REALM_SWITCH_PATH) + '">' +
      '<label for="realmpick">' + t.html('console.shell.trustRealm') +
      '</label>' +
      '<input type="hidden" name="to" value="' +
        kit.esc(page.path) + '">' +
      '<div class="realmpickrow">' +
        '<select id="realmpick" name="realm">' + options + '</select>' +
        '<button class="secondary">' + t.html('console.shell.go') +
        '</button>' +
      '</div></form>';
  }

  // THE BREADCRUMB TRAIL, AND IT IS ON EVERY PAGE RATHER THAN ONLY ON A
  // DRILL-DOWN.
  //
  // One line under the nav saying where the reader is and offering every level
  // above them: `Admin console › Applications › rfc9700-debugger`. The nav
  // answers "what else is there"; the trail answers "where am I and how do I
  // get back", which are different questions — the tab for the section you are
  // standing in is exactly the tab that tells you nothing about the page you
  // are standing on.
  //
  // Three things about it are deliberate.
  //
  // The section crumb on a drill-down is `up.href`, which carries THE FILTER
  // AND THE PAGE the reader clicked in from (see kit.listViewOf()), so the
  // trail goes back to where they were rather than to the top of an unfiltered
  // list. That is the whole difference between a breadcrumb and a link to the
  // section.
  //
  // The last crumb is NOT a link. It is the page being drawn, and a crumb that
  // reloads the page you are on is a control that does nothing — which teaches
  // a reader not to trust the ones beside it.
  //
  // The root crumb is `Admin console` on every page including `/admin` itself,
  // where it is the only crumb and is not a link. A trail that appeared on some
  // pages and not others would be a trail nobody looks for.
  /**
   * Draws the breadcrumb trail from `Admin console` to the current page.
   *
   * On a drill-down the section crumb goes back to the filter and page the
   * reader came from. The last crumb is never a link.
   *
   * @param active - the path of the page being drawn, or empty
   * @param up - upTo()'s answer on a drill-down, or nothing
   * @param title - the page's title, used where the page has no NAV row
   * @param labels - every console page's nav label by path (the shell
   *   answer's `navLabels`)
   * @param t - optional; the translator, the default when left out
   * @param tabs - optional; the open tab path, outermost first
   *   (`openTabs()`'s answer): each `{ label, href }`, `href` the tab's
   *   own `#<id>`
   * @param self - optional; the page's own address with no fragment, what
   *   the page's crumb links to once tab crumbs follow it
   * @returns the trail as HTML
   */
  static trailBar(active, up, title, labels, t?, tabs?, self?) {
    t = t || kit.context().t;
    const crumbs: any[] = [{ label: t.text('console.shell.adminConsole'),
                      href: active === '/admin' ? null : '/admin' }];
    if (active !== '/admin') {
      const known = labels || {};
      const item = Object.prototype.hasOwnProperty.call(known, active)
        ? { label: WebShell.navLabel(t, active, known[active]) } : null;
      // THE TITLE WHEN THE PAGE IS NOT IN THE NAV, which is every page this
      // shell draws that is not a console page: the sign-out confirmation, the
      // callback's refusal, the gate's own. Those pass `active` as '' or null,
      // so the leaf was an EMPTY crumb — "Admin console ›" with nothing after
      // it — on exactly the pages whose title is the only thing saying what
      // happened.
      const label = item ? item.label
        : ((!up && title) || active || title);
      if (up) {
        crumbs.push({ label: label, href: up.href,
                      // Said in the tooltip rather than in the crumb, because
                      // "as you left it" is reassurance for somebody who
                      // wonders and noise for everybody else — and a crumb
                      // whose text changes with the filter is a crumb that
                      // moves under the pointer.
                      title: up.filtered
                        ? t.text('console.shell.backToFiltered',
                                 { label: label })
                        : t.text('console.shell.backTo', { label: label }) });
        // CRUMBS BETWEEN THE SECTION AND THE LEAF (#1068): a page reached from
        // a drill-down names it, such as the person a one-time page is about.
        // Each is a link to a real page; the leaf below is not.
        (Array.isArray(up.via) ? up.via : []).forEach(function (one) {
          if (one && one.label && one.href) {
            crumbs.push({ label: WebShell.shortCrumb(one.label),
                          href: String(one.href),
                          title: String(one.label) });
          }
        });
        crumbs.push({ label: WebShell.shortCrumb(up.leaf || title),
                      title: String(up.leaf || title) });
      } else {
        crumbs.push({ label: label });
      }
    }
    // THE OPEN TAB AND SUB-TAB, AFTER THE PAGE (rcbj 2026-11-15, which
    // reverses "a tabbed page's own trail names no open tab"): Admin
    // console › XACML › Remote PEPs › the PEP › Listener › Create a new
    // listener. The page's own crumb becomes a link to the page with no
    // fragment (its first tab), each tab but the deepest a link to its
    // anchor, and the deepest the plain leaf, as the last crumb always is.
    // The runtime draws the trail again on every fragment change, so it
    // cannot go stale on a tab press (ConsoleRuntime.redrawTrail()).
    const open = (Array.isArray(tabs) ? tabs : []).filter(function (one) {
      return one && one.label && one.href;
    });
    if (open.length) {
      const page = crumbs[crumbs.length - 1];
      if (!page.href) {
        page.href = String(self || active || '/admin');
      }
      open.forEach(function (one, index) {
        crumbs.push({ label: WebShell.shortCrumb(one.label),
                      href: index === open.length - 1 ? null
                        : String(one.href),
                      title: String(one.label) });
      });
    }
    const html = '<p class="crumb">' + crumbs.map(function (crumb, index) {
      const sep = index ? '<span class="sep">&rsaquo;</span>' : '';
      if (!crumb.href) {
        return sep + '<span class="leaf"' +
          (crumb.title ? ' title="' + kit.esc(crumb.title) + '"' : '') + '>' +
          kit.esc(crumb.label) + '</span>';
      }
      return sep + '<a href="' + kit.esc(crumb.href) + '"' +
        (crumb.title ? ' title="' + kit.esc(crumb.title) + '"' : '') + '>' +
        kit.esc(crumb.label) + '</a>';
    }).join('') + '</p>';
    return html;
  }

  /**
   * Shortens a crumb's text to MAX_CRUMB characters with an ellipsis.
   *
   * @param text - the crumb's text
   * @returns the text, cut if it was longer
   */
  static shortCrumb(text) {
    const value = String(text == null ? '' : text);
    return value.length > WebShell.MAX_CRUMB
      ? value.slice(0, WebShell.MAX_CRUMB - 1) + '…' :
           value;
  }

  // ---------------------------------------------------------------------------
  // THE PAGE'S TAB TREE, READ FROM THE BODY IT WAS DRAWN WITH (rcbj
  // 2026-11-15: the trail names the open tab and sub-tab). The tabs are
  // `kit.tabbedPanels()` and `kit.subTabbedPanels()`'s markup: a `.tabs` or
  // `.subtabs` holding a `nav.tabbar` of links and a `.tabpanel` or
  // `.subpanel` per drawn tab. The tree is read from the SAME string the
  // page is drawn from, so the trail cannot name a tab the page does not
  // have, and node can hold it without a DOM. Each root records its links
  // (`label`, `href`, `first`) and its panels (`id`, `first`, every `id`
  // inside it, and the roots nested in it).
  // ---------------------------------------------------------------------------
  static readonly VOID_TAGS = ['area', 'base', 'br', 'col', 'embed', 'hr',
    'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'];

  /**
   * Reads a page body's tab bars into a tree.
   *
   * @param html - the page's body, as drawn
   * @returns the outermost tab roots, in document order
   */
  static tabTreeOf(html: string): Json[] {
    const top: Json[] = [];
    // One entry per open element: its name, and what it is to the tree.
    const stack: Json[] = [];
    const token = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z][\w-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>|([^<]+)|</g;
    const attrOf = function (attrs: string, name: string): string | null {
      const re = /([^\s"'=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
      let m = re.exec(attrs);
      while (m) {
        if (m[1].toLowerCase() === name) {
          const v = m[2] !== undefined ? m[2]
            : (m[3] !== undefined ? m[3] : (m[4] || ''));
          return WebShell.unescapeHtml(v);
        }
        m = re.exec(attrs);
      }
      return null;
    };
    const scopeRoots = function (): Json[] {
      for (let i = stack.length - 1; i >= 0; i--) {
        if (stack[i].panel) {
          return stack[i].panel.roots;
        }
      }
      return top;
    };
    let raw = '';
    let m = token.exec(String(html || ''));
    while (m) {
      if (raw) {
        // Inside a <script>, <style> or <textarea>: text until its close.
        if (m[1] === '/' && m[2] && m[2].toLowerCase() === raw) {
          raw = '';
          stack.pop();
        }
      } else if (m[2] && m[1] === '/') {
        const name = m[2].toLowerCase();
        for (let i = stack.length - 1; i >= 0; i--) {
          if (stack[i].name === name) {
            stack.length = i;
            break;
          }
        }
      } else if (m[2]) {
        const name = m[2].toLowerCase();
        const attrs = m[3] || '';
        const classes = (attrOf(attrs, 'class') || '').split(/\s+/);
        const has = function (c: string): boolean {
          return classes.indexOf(c) >= 0;
        };
        const id = attrOf(attrs, 'id');
        if (id) {
          stack.forEach(function (one) {
            if (one.panel) {
              one.panel.ids.push(id);
            }
          });
        }
        const parent = stack.length ? stack[stack.length - 1] : null;
        const entry: Json = { name: name };
        if (name === 'div' && (has('tabs') || has('subtabs'))) {
          entry.root = { links: [], panels: [] };
          scopeRoots().push(entry.root);
        } else if (parent && parent.root && name === 'nav' &&
                   has('tabbar')) {
          entry.bar = parent.root;
        } else if (parent && parent.bar && name === 'a') {
          entry.link = { label: '', href: attrOf(attrs, 'href') || '',
                         first: has('first') };
          parent.bar.links.push(entry.link);
        } else if (parent && parent.root && id &&
                   (has('tabpanel') || has('subpanel'))) {
          entry.panel = { id: id, first: has('first'), ids: [], roots: [] };
          parent.root.panels.push(entry.panel);
        }
        const selfClosing = /\/\s*$/.test(attrs);
        if (WebShell.VOID_TAGS.indexOf(name) < 0 && !selfClosing) {
          stack.push(entry);
          if (name === 'script' || name === 'style' || name === 'textarea') {
            raw = name;
          }
        }
      } else if (m[4]) {
        for (let i = stack.length - 1; i >= 0; i--) {
          if (stack[i].link) {
            stack[i].link.label += WebShell.unescapeHtml(m[4]);
            break;
          }
        }
      }
      m = token.exec(String(html || ''));
    }
    return top;
  }

  /**
   * The tabs open for a fragment, outermost first, as `markOpenTabs()`
   * marks them: in each bar the tab whose panel is or holds the target,
   * else its `first`, else its first. A tab that links to another page (a
   * drill-down's, rule 7a) is open but is no crumb — that trail already
   * names it — and the walk goes on into the panel drawn.
   *
   * @param roots - `tabTreeOf()`'s answer
   * @param fragment - the address's fragment, with or without its `#`
   * @returns `{ label, href }` per open tab of this page
   */
  static openTabs(roots: Json[], fragment: string): Json[] {
    const target = String(fragment || '').replace(/^#/, '');
    const holds = function (panel: Json): boolean {
      return !!target && !!panel &&
        (panel.id === target || panel.ids.indexOf(target) >= 0);
    };
    const panelFor = function (root: Json, link: Json): Json {
      const href = String(link.href || '');
      if (href.charAt(0) === '#') {
        return root.panels.filter(function (p: Json) {
          return p.id === href.slice(1);
        })[0] || null;
      }
      return root.panels.filter(function (p: Json) {
        return p.first;
      })[0] || null;
    };
    const path: Json[] = [];
    let level = Array.isArray(roots) ? roots : [];
    // Bounded by the depth of the tree; the guard is for a malformed one.
    for (let depth = 0; level.length && depth < 16; depth++) {
      const root = level.filter(function (r: Json) {
        return r.panels.some(holds);
      })[0] || level[0];
      let link = root.links.filter(function (l: Json) {
        return holds(panelFor(root, l)) &&
          String(l.href || '').charAt(0) === '#';
      })[0] || null;
      if (!link) {
        link = root.links.filter(function (l: Json) {
          return l.first;
        })[0] || root.links[0] || null;
      }
      if (!link) {
        break;
      }
      if (String(link.href).charAt(0) === '#' && link.label.trim()) {
        path.push({ label: link.label.trim(), href: link.href });
      }
      const panel = panelFor(root, link);
      level = panel ? panel.roots : [];
    }
    return path;
  }

  // The five entities `kit.esc()` writes, and numeric references.
  static unescapeHtml(text: string): string {
    return String(text).replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp);/g,
      function (whole: string, name: string): string {
        if (name.charAt(0) === '#') {
          const code = name.charAt(1).toLowerCase() === 'x'
            ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
          return code > 0 && code < 0x110000 ? String.fromCodePoint(code)
            : whole;
        }
        return ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'",
                  nbsp: ' ' } as Json)[name];
      });
  }

  /**
   * Draws the banner saying what the gate makes of this reader.
   *
   * It covers the gate off, nobody signed in, the open and bootstrap windows,
   * an unclaimed product console, a closed console and the roles held.
   *
   * @param gate - the gate state
   * @param t - optional; the translator, the default when left out
   * @returns the banner as HTML
   */
  static gateBanner(shell, t?) {
    t = t || kit.context().t;
    const gate = shell.gate;
    const info = gate || {};
    if (!info.enforced) {
      return WebShell.openBanner(t);
    }
    // ---------------------------------------------------------------------
    // NOBODY IS SIGNED IN, WHICH IS A FOURTH STATE THIS BANNER DID NOT HAVE
    // (2026-09-10) — AND IT WAS REACHED ON THE ONE PAGE THAT IS ABOUT IT.
    //
    // Three pages are drawn in this state: the sign-out confirmation, the
    // callback's refusal, and the 401 a form POSTed without a session gets.
    // With no fourth branch every one of them fell through to the last one
    // below and read **"Signed in as `(nobody)`, holding no console role. This
    // is a READ-ONLY view"** — three sentences of which the first is false, the
    // second is meaningless and the third describes a console this reader
    // cannot open at all. Directly above a page whose whole text is that they
    // have just signed out.
    //
    // It is a branch rather than an empty string for the reason the banner is
    // on every page in the first place: this is the line that says what the
    // gate makes of the request, and a page that says nothing about it leaves a
    // reader who has met the other three states to guess which one this is.
    // `sideColumn()` below takes the NAVIGATION away in this state and this
    // keeps the SENTENCE, which is the difference between a control that cannot
    // work and a fact about why.
    // ---------------------------------------------------------------------
    if (!info.session) {
      return '<div class="warn">' + t.html('console.shell.noSession.text') +
        '<a href="/admin">' + t.html('console.shell.openConsole') + '</a>' +
        t.html('console.shell.noSession.after') + '</div>';
    }
    // `(nobody)` is drawn inside the <code> and stays as it is.
    const who = info.username || '(nobody)';
    const elsewhere = WebShell.foreignSessionNote(info, t);
    const rbac = '<a href="/admin/rbac">' + t.html('console.shell.adminRoles') +
      '</a>';
    if (info.open && info.bootstrap && info.bootstrap.seeded) {
      return kit.warn(t.html('console.shell.bootstrap.text', {
        who: who, boot: info.bootstrap.username, read: info.readGroup,
        write: info.writeGroup, security: info.securityGroup }) + rbac +
        t.html('console.shell.bootstrap.after') + elsewhere);
    }
    if (info.open) {
      return kit.warn(t.html('console.shell.openRoster.text', {
        who: who, read: info.readGroup, write: info.writeGroup,
        security: info.securityGroup }) +
        '<strong>' + t.html('console.shell.openRoster.grant') + rbac +
        '</strong>' + t.html('console.shell.openRoster.after') + elsewhere);
    }
    // PRODUCT MODE, BEFORE THE CLAIM (2026-09-22, #103): the window does not
    // open, so a reader drawn a page here is being refused, and the sentence
    // says what would let them in. The bootstrap administrator is named in
    // <code> where the gate knows the name, and described where it does not
    // — a `select` in the message, so a translation says both.
    if (info.bootstrapPasswordRequired || info.windowWithheld) {
      const named = !!(info.bootstrap && info.bootstrap.username);
      return kit.warn(t.html('console.shell.unclaimed', {
        who: who, named: named ? 'yes' : 'no',
        boot: named ? info.bootstrap.username : '' }) + elsewhere);
    }
    if (info.closed) {
      // Rendered for completeness rather than because a reader will meet it: a
      // request in this state is refused before a page is drawn. It is
      // reachable on the refusal page itself, which IS drawn.
      return '<div class="err"><strong>Nobody can use this console.</strong> ' +
        'No role has a member, and ' +
        (info.bootstrap && info.bootstrap.seeded && info.bootstrap.claimedAt
          ? 'the bootstrap administrator has already signed in, which closed ' +
            'the open window. '
          : (info.windowOpens === false
              ? 'this is product mode, which never opens the console to ' +
                'whoever signs in. '
              : '<code>admin.openWhenEmpty</code> is off. ')) +
        '<code>POST /admin-api/rbac/grant</code> is the way back in — it ' +
        'takes an access token carrying <code>admin:write</code> rather than ' +
        'this console\'s session, which is why it still works when this page ' +
        'cannot.</div>';
    }
    const held = (info.roles || []).map(function (id) {
      const label = (shell.roleLabels || {})[id];
      return '<strong>' + kit.esc(label || id) + '</strong>';
    }).join(t.html('console.shell.and'));
    return '<div class="ok">' + t.html('console.shell.ok.lead',
                                       { who: who }) +
      (held || t.html('console.shell.ok.noRole')) +
      (info.write
        ? t.html('console.shell.ok.write')
        : t.html('console.shell.ok.read', { group: info.writeGroup })) +
      ' <a href="/admin/rbac">' + t.html('console.shell.ok.whoHolds') +
      '</a>' + t.html('console.shell.ok.ending') + '<a ' +
      'href="/logout">/logout</a>' + t.html('console.shell.ok.logout') +
      '<a href="/oauth2/logout">/oauth2/logout</a>' +
      t.html('console.shell.ok.oidc') +
      '<a href="/admin/logout">/admin/logout</a>' +
      t.html('console.shell.ok.operator') + elsewhere + '</div>';
  }

  // SAID WHEN — AND ONLY WHEN — THE SESSION BELONGS TO ANOTHER REALM.
  //
  // **NOT DRAWN SINCE 2026-09-06.** `consoleRpSession()` (admin-core/
  // admin_views.js) answers `foreign: false` always — a relying-party session
  // belongs to the surface that minted it — so `info.foreignSession` is never
  // true and this returns ''. It is kept because the banner still reads the
  // member; the text below describes the arrangement it was written for.
  //
  // The console follows its reader across realms (the function that did it,
  // `sessionAnywhere()` in authn.js, is `consoleSession()` now), which is what
  // makes the switcher a switcher rather than a sign-in screen. Doing it
  // silently would be the wrong kind of quiet: a realm is a whole logical copy
  // of this service, so a reader looking at the default realm's tokens on a
  // session minted in `acme` is one keystroke from believing the two realms
  // share the sessions as well — and the next thing they conclude is that
  // `/oauth2/authorize` would have accepted it, which it would not.
  //
  // So the banner names the realm the session is held by, and says the one
  // thing that is easy to get wrong about it. It is empty in every other case,
  // including every service that has defined no realm.
  /**
   * Draws the sentence saying the session belongs to another realm.
   *
   * It is empty in practice: a console session is never foreign now.
   *
   * @param info - the gate state
   * @param t - optional; the translator, the default when left out
   * @returns the sentence as HTML, or an empty string
   */
  static foreignSessionNote(info, t?) {
    if (!info.foreignSession || !info.sessionRealm) {
      return '';
    }
    t = t || kit.context().t;
    return t.html('console.shell.foreign', { name: info.sessionRealm.name,
                                             id: info.sessionRealm.id }) +
      ' <a href="/admin/realms">' + t.html('console.shell.foreign.link') +
      '</a>.';
  }

  // The one line every console page of a realm being removed carries (#294),
  // pointing at the page that says the rest.
  /**
   * Draws the line every console page of a realm being removed carries,
   * linking to the realm's own page.
   *
   * @returns the banner as HTML, or an empty string when the realm is not
   *   being removed or no realm registry answers
   */
  static retiringBanner(shell, t?) {
    const state = shell.retiring;
    if (!state) {
      return '';
    }
    t = t || kit.context().t;
    // `why` is the server's sentence, drawn as it came.
    return kit.warn(t.html('console.shell.retiring', {
      state: state.interrupted ? 'stuck' : 'removing' }) + ' ' +
      kit.esc(state.why) + ' <a href="/admin/realms?realm=' +
      encodeURIComponent(shell.realm.id) + '">' +
      t.html('console.shell.retiring.link') + '</a>' +
      t.html('console.shell.retiring.after'));
  }

  // THE REFRESH CONTROL, at the top of every page in this console.
  //
  // A LINK RATHER THAN A BUTTON, and this service's own CSP is the reason
  // rather than taste: `script-src 'none'` (see CLAUDE.md) means there is no
  // `location.reload()` to be had anywhere in here, and a <form method="get">
  // to the same path would silently drop the query string it was submitted with
  // unless every parameter were re-emitted as a hidden field. An <a> to the
  // current URL fetches the page again either way, because respond() sends
  // every page `Cache-Control: no-store` — so this is a real refresh and not a
  // possibly-cached one.
  //
  // It is worth having at all because every page in this console describes LIVE
  // state held in memory — counts, sessions, tokens expiring while they are
  // being read, a directory something else is writing — so "is this still
  // true?" is a question a reader has on all of them, and until now the only
  // answer was the browser's own reload with a stale `?notice=` still on the
  // URL.
  //
  // It is drawn in the QUIET form of a.btn on purpose. It is on every page
  // beside the heading, and a solid dark button in that position would read as
  // the most important thing on the page on all of them.
  //
  // **AND IT IS DRAWN ONLY WHERE THERE IS A PAGE TO RELOAD (2026-09-10)**,
  // which is `signOutControl()`'s test below and `sideColumn()`'s, met by a
  // third control on the same page. The sign-out confirmation is the answer to
  // a POST: its URL is `/admin/signout`, so Refresh there is a GET of a route
  // that has no GET — the gate sees no session and sends the reader into a
  // fresh sign-in flow. A control labelled *load this page again* that instead
  // starts a sign-in is worse than one that is missing, and the sentence above
  // is not true of that page either: what it describes is a session that has
  // ENDED, which is the one thing on this console that will not have changed
  // since it was drawn.
  /**
   * Draws the Refresh link at the top of a page.
   *
   * @param req - the request
   * @param gate - the gate state
   * @returns the link as HTML; empty when the gate is on and nobody is
   *   signed in
   */
  static refreshLink(shell, page, t?) {
    const gate = shell.gate;
    if (gate && gate.enforced && !gate.session) {
      return '';
    }
    t = t || kit.context().t;
    return '<a class="btn secondary" href="' +
      kit.esc(WebShell.refreshHref(page.path)) +
      '" title="' + kit.esc(t.text('console.shell.refresh.title')) + '">' +
      t.html('console.shell.refresh') + '</a>';
  }

  // WHERE "REFRESH" POINTS: the page the reader is on, with the message
  // parameters taken back off.
  //
  // Root-relative and WITHOUT the realm prefix, which is the one thing here
  // that is easy to get wrong. app.js rewrites every `href="/…` on the way out
  // to carry the realm being read, so handing it `req.originalUrl` — which
  // already carries one — would produce /realm/acme/realm/acme/admin/tokens and
  // a 404 a long way from this function. realmRelativePath() is that same URL
  // with the prefix off, which is exactly what the rewrite expects to be given.
  //
  // `notice` and `error` come off because respondToAction() puts them there on
  // the redirect after a form POST: they describe something that has ALREADY
  // happened, and a Refresh that carried them would re-announce "12 tokens
  // revoked" over a page where nothing had been revoked this time. Everything
  // else survives — the filter, the page number, the search — because that is
  // what the reader is looking at, which is why this is a subtraction and not a
  // bare path.
  /**
   * Returns where Refresh points: this page without `notice` and `error`.
   *
   * @param req - the request
   * @returns the root-relative path and query, without the realm prefix
   */
  static refreshHref(path) {
    const here = String(path || '/admin');
    const cut = here.indexOf('?');
    if (cut < 0) {
      return here;
    }
    const params = new URLSearchParams(here.slice(cut + 1));
    params.delete('notice');
    params.delete('error');
    const query = params.toString();
    return query ? here.slice(0, cut) + '?' + query : here.slice(0, cut);
  }

  // ---------------------------------------------------------------------------
  // THE ACCOUNT MENU, at the top of every page in this console (2026-09-10).
  //
  // It holds two things — a link to this person's OWN account in the user
  // portal, and the Sign out button that used to sit bare in that corner. They
  // belong together because they are the two controls on this console that are
  // about the READER rather than about the service: everything else on every
  // page here changes what some protocol endpoint does for somebody else.
  //
  // **IT IS A `<details>`, WHICH IS TO SAY IT IS NOT A SCRIPT.** `script-src
  // 'none'` covers every page of this console but `/admin/api-explorer` (see
  // CLAUDE.md), and the test for an exception is that the page CANNOT work
  // without one — which a menu plainly can: `<details>`/`<summary>` opens and
  // closes with no JavaScript at all, and it is the same answer the console's
  // collapsible prose got. A new scripted page needs the argument made from
  // scratch and "it is a menu, menus have scripts" is not one.
  //
  // **WHAT THAT COSTS IS SAID OUT LOUD RATHER THAN LEFT TO BE DISCOVERED**: an
  // open `<details>` does not close when you click somewhere else on the page,
  // because closing it would take a listener on the document. It closes when
  // the summary is clicked again, and it is closed on every page load because
  // nothing remembers it. That is the same trade the two pictures made when
  // they lost pan and zoom, and the collapse-all switch the console does not
  // have.
  //
  // **IT IS DRAWN ONLY WHEN SOMEBODY IS SIGNED IN**, which is
  // `signOutControl()`'s test read once more rather than a new one: with the
  // gate off there may be no session at all, and a menu whose first row is
  // "your account" and whose second signs nobody out would be two controls that
  // cannot do anything. The summary is the USERNAME, so the answer to "who am I
  // signed in as here" is on every page of this console without opening
  // anything — which the bare button never gave.
  // ---------------------------------------------------------------------------
  /**
   * Draws the account menu: the reader's portal link and Sign out.
   *
   * It is a `<details>`, so it needs no script.
   *
   * @param req - the request
   * @param gate - the gate state
   * @returns the menu as HTML; empty when there is no session
   */
  static userMenu(shell, t?, page?) {
    const gate = shell.gate;
    if (!gate || !gate.session) {
      return '';
    }
    t = t || kit.context().t;
    // SEVERAL ACCOUNTS IN THE BROWSER (#561): the other signed-in accounts,
    // Sign in with another account, then Sign out as before (which the
    // runtime sends to `/logout` with this tab's account as the hint). Only
    // where the browser's account list said the setting is on; otherwise
    // that block is the one it always was, to the byte. The portal link
    // names this menu's username either way.
    const accounts = page && page.accounts && page.accounts.enabled
      ? '<div id="' + WebShell.ACCOUNTS_ID + '" class="usermenuaccounts">' +
        WebShell.accountItems(page.accounts, page.subject, t) + '</div>'
      : '';
    const portal = WebShell.portalAccountHref(shell.portalHref,
      gate.username);
    const html = '<details class="usermenu">' +
      '<summary title="' +
      kit.esc(t.text('console.shell.menu.title', { user: gate.username })) +
      '">' + (gate.photo
        ? '<img class="menuphoto" alt="" src="' + kit.esc(gate.photo) + '">'
        : '') + kit.esc(gate.username) + '</summary>' +
      '<div class="usermenupanel">' +
      '<p class="usermenuwho">' +
      t.html('console.shell.menu.who', { user: gate.username }) + '</p>' +
      '<a href="' + kit.esc(portal) + '" title="' +
      kit.esc(t.text('console.shell.menu.account.title')) + '">' +
      t.html('console.shell.menu.account') + '</a>' + accounts +
      WebShell.signOutControl(gate, t) +
      '</div></details>';
    return html;
  }

  // THE PERSON THE MENU IS SHOWING, on the portal link. The portal keeps
  // its own tab account and sends that as `login_hint`. A name that
  // matches no live session is the sign-in screen (STS-AUTHN-0341) rather
  // than this console's sign-on session. Naming this username makes the
  // portal ask for this person. The server's `portalHref` stays bare.
  /**
   * The portal link, naming the person this console is showing.
   *
   * @param href - `shell.portalHref`, the bare address
   * @param username - the gate's username; empty adds nothing
   * @returns the href
   */
  static portalAccountHref(href, username) {
    const base = String(href || '');
    const name = String(username || '');
    if (!name) {
      return base;
    }
    return base + (base.indexOf('?') < 0 ? '?' : '&') + 'login_hint=' +
      encodeURIComponent(name);
  }

  // THE ACCOUNT MENU'S SWITCH (#561): one button per OTHER signed-in account
  // of the browser, and Sign in with another account. BUTTONS AND NOT LINKS:
  // a switch is an act — it asks first over unsaved changes, aborts what is
  // in flight and discards the tab's views — which the runtime does on the
  // press (`ConsoleRuntime.switchAccount()`), and an account's key is
  // carried, never a sid.
  //
  // **SWITCH USER IS A GROUP OF ITS OWN SINCE #751** (rcbj: "an option to
  // switch users while keeping the current user signed in"). The heading is
  // drawn whether or not another account is signed in yet — with none it
  // says so, so the option is where the reader looks for it rather than
  // appearing only once a second account exists — and a line under the
  // buttons says what #561 already did and the reader could not see: the
  // account this tab leaves STAYS SIGNED IN, and switching back is a press
  // here, not a password. Still only with the setting on: off, the menu is
  // the one it was before #561, to the byte (`tests/multi_account_tabs.js`
  // 6) — signing in as somebody else there ENDS the browser's session, so an
  // option promising otherwise would be false.
  /**
   * Draws the account menu's Switch user group: the browser's other
   * accounts, Sign in with another account, and what a switch keeps.
   *
   * @param list - `GET /authn-api/accounts`'s answer
   * @param subject - this tab's subject
   * @param t - optional; the translator, the default when left out
   * @returns the items as HTML
   */
  static accountItems(list, subject, t?) {
    t = t || kit.context().t;
    const others = WebAccounts.live(list).filter(function (one) {
      return String(one.sub || '') !== String(subject || '');
    });
    return '<p class="usermenuwho">' + t.html('console.shell.menu.switch') +
      '</p>' +
      (others.length
        ? others.map(function (one) {
          return '<button type="button" class="linklike" ' +
            'data-account-action="switch" data-account-key="' +
            kit.esc(one.key) + '" title="' +
            kit.esc(t.text('console.shell.menu.switch.title',
                           { user: WebAccounts.nameOf(one) })) + '">' +
            kit.esc(WebAccounts.nameOf(one)) +
            (one.username && one.username !== WebAccounts.nameOf(one)
              ? ' <span>' + kit.esc(one.username) + '</span>' : '') +
            '</button>';
        }).join('')
        : '<p class="usermenuwho" data-account-none="1">' +
          t.html('console.shell.menu.switch.none') + '</p>') +
      '<button type="button" class="linklike" data-account-action="another" ' +
      'title="' + kit.esc(t.text('console.shell.menu.another.title')) + '">' +
      t.html('console.shell.menu.another') + '</button>' +
      '<p class="usermenuwho">' + t.html('console.shell.menu.switch.kept') +
      '</p>';
  }

  // ---------------------------------------------------------------------------
  // THE SIGN OUT BUTTON, at the top of every page in this console (2026-09-06).
  //
  // **A FORM AND NOT A LINK, WHICH IS THE OPPOSITE OF refreshLink() ABOVE**,
  // and the two are worth reading together because the reasons are opposite
  // too. A refresh is a GET of the page you are on: safe, repeatable, and a
  // browser or a scanner following it costs nothing. A sign-out CHANGES STATE,
  // and a GET that ends somebody's session is one a link prefetcher, a mail
  // scanner or a `<link rel=prefetch>` can fire without anybody clicking
  // anything — so it is a POST, it carries this session's CSRF token
  // (`withCsrf()` puts it there, and the gate checks it), and it cannot be
  // triggered by navigation.
  //
  // **IT IS DRAWN ONLY WHEN SOMEBODY IS SIGNED IN.** With the gate off there
  // may be no session at all, and a Sign out button that signs nobody out is a
  // control whose only possible outcome is a refusal — the same test that keeps
  // `/admin/applications/new`'s conditional fields off a form that cannot use
  // them, and `newUserPage()`'s whole form off a process with no directory.
  // ---------------------------------------------------------------------------
  /**
   * Draws the Sign out button, a POST form to the console's sign-out path.
   *
   * @param gate - the gate state
   * @param t - optional; the translator, the default when left out
   * @returns the form as HTML; empty when there is no session
   */
  static signOutControl(gate, t?) {
    if (!gate || !gate.session) {
      return '';
    }
    t = t || kit.context().t;
    return '<form class="signout" method="post" action="' +
           kit.esc(WebShell.SIGNOUT_PATH) +
      '"><button ' +
      'class="secondary" title="' +
      kit.esc(t.text('console.shell.signOut.title', { user: gate.username })) +
      '">' + t.html('console.shell.signOut') + '</button></form>';
  }

  // **NOT DRAWN FOR A READER WITH NO SESSION**, on the rule `refreshLink()` and
  // `sideColumn()` follow: the shell draws the sign-out page, the callback's
  // refusal and a 401 for somebody the gate has not let in, and this line names
  // a database host and the paths secrets are read from. Those belong to people
  // who may read `/admin/persistence` and `/admin/secrets`, not to anybody who
  // can reach the sign-out page.
  /**
   * Draws the footer line of runtime facts.
   *
   * A realm administrator sees only the mode.
   *
   * @param gate - the gate state
   * @param t - optional; the translator, the default when left out
   * @returns the line as HTML; empty when the gate is on and nobody is
   *   signed in
   */
  static runtimeFooter(shell, t?) {
    const gate = shell.gate;
    if (gate && gate.enforced && !gate.session) {
      return '';
    }
    t = t || kit.context().t;
    const facts = shell.runtime || {};
    // A REALM ADMINISTRATOR (2026-09-14, #32) may not read `/admin/persistence`
    // or `/admin/secrets`, so they are not handed the database host, the
    // secret-store paths or the process arrangement those pages draw — nor the
    // two links, which would only answer 403. The realm's mode is theirs.
    if (gate && gate.authority === 'realm') {
      return '<div class="runtime">' +
        t.html('console.shell.runtime.mode', { mode: facts.mode }) +
        '</div>';
    }
    const html = '<div class="runtime">' +
      t.html('console.shell.runtime.facts', {
        process: facts.process, mode: facts.mode, database: facts.database,
        kek: facts.keyEncryptionKey, password: facts.databasePassword }) +
      ' &middot; <a href="/admin/persistence">' +
      t.html('console.shell.runtime.persistence') + '</a>, ' +
      '<a href="/admin/secrets">' + t.html('console.shell.runtime.secrets') +
      '</a></div>';
    return html;
  }

  // ---------------------------------------------------------------------------
  // EVERY SECTION HEADING AND EVERY FIELD GETS A TOOLTIP, DERIVED (2026-09-05).
  //
  // **IT IS A PASS OVER THE RENDERED BODY AND NOT 391 EDITED CALL SITES**, and
  // that is the same decision the folds made: the test is on the RENDERED text,
  // not on the caller's judgement. A page written tomorrow gets its tooltips
  // with nothing added to it, and none of them can drift from the prose they
  // are taken from, because they ARE that prose read at render time. A
  // hand-written hint beside each control would have been 391 new strings and a
  // second copy of every explanation on this console — the exact drift the
  // derived-summary rule exists to prevent.
  //
  // TWO RULES, and they differ because the two things differ:
  //
  //   * **A HEADING** takes the opening sentence of the FIRST note that follows
  //     it, before the next heading. That note is what the section is about, so
  //     its first sentence is what the heading means. The note stays where it
  //     is — sections keep their folds — so this adds a hover and removes
  //     nothing.
  //   * **A FIELD** takes the nearest note ABOVE it, because a hand-built form
  //     is explained by the paragraph introducing it rather than per control.
  //     Every field in one form therefore shares a tooltip, which is honest:
  //     that paragraph is genuinely what all of them are for, and a per-field
  //     sentence does not exist to be derived. Where a real per-field
  //     description DOES exist the caller has already set `title` itself —
  //     `configRow()` and the two other settings rows do — and this pass never
  //     touches an element that has one.
  //
  // **IT ONLY EVER ADDS.** An element that already carries a `title` is left
  // exactly as it was, so every hand-placed tooltip in this file still wins and
  // this can never overwrite a better one.
  //
  // The regexes are deliberately narrow — `<h2>`/`<h3>` with no attributes at
  // all, and `<label>` with none — because this console generates its own
  // markup and those are the two shapes it generates. Anything with an
  // attribute already is either hand-tooltipped or doing something this pass
  // should not guess about.
  /**
   * Adds tooltips to headings and labels from the prose beside them.
   *
   * A heading takes the first note after it, a label the nearest note above
   * it. An element that already has a `title` is left as it was.
   *
   * @param inner - the page body as HTML
   * @returns the body with the tooltips added
   */
  static withDerivedTips(inner) {
    const body = String(inner || '');

    // The plain text of the first note or fold summary in a fragment.
    const firstProseIn = function (fragment) {
      const summary = /<summary[^>]*>([\s\S]*?)<\/summary>/.exec(fragment);
      if (summary) {
        return kit.plainTextOf(summary[1]);
      }
      const note = /<p class="note"[^>]*>([\s\S]*?)<\/p>/.exec(fragment);
      return note ? kit.plainTextOf(note[1]) : '';
    };

    // HEADINGS. The window is from the heading to the next heading, so a
    // section with no prose of its own borrows nothing from the one below it.
    //
    // The tag may already carry attributes — `<h3 id="member">` is how every
    // anchored subsection on this console is written — so the match keeps them
    // and inserts the title beside them. A tag that already has a `title` is
    // skipped whole, which is the "it only ever adds" rule.
    const out = body.replace(/<(h2|h3)([^>]*)>/g,
                             function (whole, tag, attrs, at) {
      if (/\stitle=/.test(attrs)) {
        return whole;
      }
      const rest = body.slice(at);
      const next = /<h[123][\s>]/.exec(rest.slice(whole.length));
      const window = next ? rest.slice(0, whole.length + next.index) : rest;
      const prose = firstProseIn(window);
      if (!prose) {
        return whole;
      }
      return '<' + tag + attrs + kit.tip(prose, Infinity) + '>';
    });

    // FIELDS. `lastIndexOf` rather than a forward scan: the note that explains
    // a form is above it, and the nearest one above is the one that explains
    // this form rather than the previous section's.
    //
    // `<label for="...">` is the settings rows' shape and they set their own
    // title, so those are skipped by the same rule as the headings — but a
    // hand-built `<label for="x">` with no title is not, which is why the match
    // cannot simply be the bare tag.
    const withFields = out.replace(/<label([^>]*)>/g,
                                   function (whole, attrs, at) {
      if (/\stitle=/.test(attrs)) {
        return whole;
      }
      const before = out.slice(0, at);
      const start = Math.max(before.lastIndexOf('<p class="note"'),
                             before.lastIndexOf('<summary'));
      if (start < 0) {
        return whole;
      }
      const prose = firstProseIn(before.slice(start));
      if (!prose) {
        return whole;
      }
      return '<label' + attrs + kit.tip(prose, Infinity) + '>';
    });

    return withFields;
  }
}

export = WebShell;
