// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: shell_document.ts
//
// ---------------------------------------------------------------------------
// THE ONE DOCUMENT A STATIC SURFACE ANSWERS, AND HOW ITS FILES ARE SENT
// (#570, 2026-10-12).
//
// A static surface — the admin console (#446), the user portal (#568), and
// every public page #569 converts — answers every path it owns with ONE
// document, the SHELL: a doctype, an `<html>` whose attributes tell the
// runtime where things are, the surface's stylesheet and script, a notice
// for a browser that runs no script, and nothing else. The console and the
// portal each wrote theirs by hand; this is the one writer, and they draw
// theirs through it byte for byte (`tests/web_foundation.js` holds the bytes).
//
// WHAT A SHELL CARRIES, AND WHY EACH IS HERE:
//
//   * `<html lang>` and, where given, `dir`; then the `data-sts-*`
//     ATTRIBUTES, each drawn only where it has a value — the bases of the
//     applications on other listeners (#472), which `web_page.ts` reads, and
//     for a translated surface `PageLocale.shellAttributes()` (the build, the
//     chooser's choice, the locale policy's default). A service with no
//     custom listener draws the document it always did.
//   * THE STYLESHEETS AND THE SCRIPT, root-relative, so `common/app.js`'s
//     realm rewrite puts them under the realm the shell was asked in. The
//     script is `defer`.
//   * A `<noscript>` NOTICE AND NOTHING ELSE for a browser with script
//     blocked: rcbj's decision on #569 is that script is REQUIRED on every
//     static surface, with no server-drawn fallback, so the notice says what
//     the page is and that it needs its script.
//     SINCE #2220 THE NOTICE IS IN THE REQUEST'S LANGUAGE: each surface
//     draws it from the `browser` catalog through `ShellDocument.said()`
//     with the page's translator (`translator()`, the ambient request's,
//     `PageLocale` — the chooser's cookie, `Accept-Language`, the locale
//     policy), and the writer marks it `lang`/`dir` where that is not the
//     document's, and adds the link to what this service needs from a
//     browser (`WebDocLinks.browserSupport()`).
//   * THE BROWSER CHECK FIRST (#2220): `/web/browser-check.js`, deferred and
//     before the surface's script, and the notice it shows HIDDEN after the
//     body's opening markup (`#sts-browser-check`), in the request's
//     language. The script is ECMAScript 5 (`common/web_browser_check.ts`):
//     a browser without `fetch`, `TextEncoder`, `URL` or ECMAScript 2022 is
//     told so in place of a page that never draws. Both are this
//     service's own files and neither is inline: each is admitted by its
//     hash and the response's nonce (`script_integrity.ts`). Left out only
//     where `browserCheck` is false, which a specification's own response
//     says (`kerberos/spnego_authn.ts`, as for the footer).
//   * A REFUSAL in place of the notice, and NO script, where the surface
//     already knows it cannot work here (the console's callback refused).
//   * `data-sts-accounts="on"` WHERE `authn.multipleAccounts` IS ON in the
//     ambient realm (#561), and nothing at all where it is off. Every
//     runtime reads its browser's account list (`GET /authn-api/accounts`)
//     only where the shell says so (`WebAccounts.announced()`), so with the
//     setting off a page makes exactly the requests it made before #561 and
//     its shell is to the byte the one it was. Drawn HERE rather than by
//     each surface so that no shell can forget it: every static surface's
//     document comes through `document()`.
//   * `data-sts-own-origins` AND `data-sts-trusted-hosts` (ASVS 5.0.0
//     3.7.3): what `common/web_leaving.ts` needs to tell a link that stays
//     inside this service from one that leaves it — this service's other
//     origins, and the outbound gate's hosts while the realm lets them skip
//     the notice (`common/leaving_notice.ts`). Each only where it has a
//     value, so a plain deployment's shell is unchanged, and only on a
//     shell whose spec says `leavingNotice: true` — the four surfaces that
//     install the notice, never a sign-in screen.
//
// HOW IT IS SENT (`serve()`): `Cache-Control: no-store` — the document is
// public and carries nothing, but its attributes are per request — and the
// CONTENT SECURITY POLICY ONLY THROUGH `app.contentSecurityPolicy()`, which
// re-adds `frame-ancestors` and `base-uri` whatever is asked (the root
// CLAUDE.md's rule): `script-src` the nonce and hashes of the scripts the
// document drew (`script_integrity.ts`), `connect-src 'self'` plus the
// origins of the other listeners the runtime calls, `style-src`, and what a
// surface adds. Compressed or not, as the surface says: a compressed body
// passes `app.js`'s realm rewrite untouched, so `serve()` does the rewrite
// first — and the uncompressed one is left to that rewrite, as every page is.
//
// AND A SURFACE'S OWN FILES (`readFile()`, `sendFile()`): its built bundle
// with the `.br` and `.gz` the image build wrote beside it, read once, and
// sent in the coding the request accepts (`acceptedEncoding()`, `q=0`
// refusing one), with `Vary: Accept-Encoding`. Only a surface's own static
// files are compressed: an API or protocol answer often carries a secret
// beside text the caller chose, which is what BREACH reads through
// compression. `AdminConsole.sendConsoleFile()` was this code until #570.
//
// A LIBRARY (rule 3) and a static utility class: `helpers` (the logger) and
// node's `zlib`, `fs` and `path`. It takes the express app as an argument
// rather than requiring `common/app`, so a module that cannot require the
// app at load can still draw a shell, and it registers nothing.
// ---------------------------------------------------------------------------

import zlib = require('zlib');
import fs = require('fs');
import path = require('path');
import helpers = require('./helpers');
import config = require('./config');
import WebDocLinks = require('./web_doc_links');
import LeavingNotice = require('./leaving_notice');
import ScriptIntegrity = require('./script_integrity');
import errorCodes = require('./error_codes');
import HttpStatus = require('./http_status');

const { log } = helpers;

type Json = any;

/**
 * What a shell document is drawn from.
 */
interface ShellSpec {
  // The document's title, as text.
  title: string;
  // `<html lang>`; `en` where left out.
  lang?: string;
  // `<html dir>`, drawn only where given.
  dir?: string;
  // `data-sts-*` attributes, in order; one with an empty value is left out.
  attributes?: Array<[string, string]>;
  // The viewport meta's content.
  viewport?: string;
  // The stylesheets' hrefs, root-relative.
  stylesheets: string[];
  // The script's src, root-relative; left out with a refusal.
  script: string;
  // THE RESPONSE'S SCRIPTS (ASVS 5.0.0 3.4.3, #2402): the set the caller
  // made with `ShellDocument.scripts()` and hands, the same object, to
  // `policy()` or `serve()`. Every tag is drawn through it, and the policy
  // is what it drew. A caller that leaves it out (a test reading the bytes)
  // gets a set of its own, which nothing can then send.
  scripts: ScriptIntegrity.Scripts;
  // The body's markup before the notice, and after it.
  open: string;
  close: string;
  // The `<noscript>` notice's markup, and the markup after it while the
  // script loads.
  noscript: string;
  loading: string;
  // Markup drawn instead of the notice, with no script, where the surface
  // cannot work here; null or undefined where it can.
  refusal?: string | null;
  // WHETHER THE REALM'S SIGN-IN APPEARANCE APPLIES (#717,
  // `common/branding.ts`): its stylesheet after the others, its layout and
  // brand facts on `<html>`. Left out, it applies to a shell that links the
  // card (`/web/card.css`) and to no other; true or false says so outright
  // (the portal, which has a stylesheet of its own).
  branded?: boolean;
  // WHETHER THE SURFACE'S RUNTIME ASKS BEFORE A LINK LEAVES THIS SERVICE
  // (ASVS 5.0.0 3.7.3, `common/web_leaving.ts`): only then are the notice's
  // facts — this service's other origins and the hosts the realm trusts —
  // drawn on `<html>`. Left out, neither is: a surface that never installs
  // the notice (the sign-in screens) must not publish the trusted hosts to
  // whoever loads it.
  leavingNotice?: boolean;
  // How an attribute value or the title is escaped; `&#39;` for an
  // apostrophe where left out (the console passes its `&apos;` one).
  esc?: (value: unknown) => string;
  // THE PAGE FOOTER (rcbj, 2026-11-14; `common/page_footer.ts`): drawn at
  // the end of the body, with `/web/footer.css` linked last, unless this is
  // false — which only a specification's own response says
  // (`kerberos/spnego_authn.ts`, RFC 4559's exchange).
  footer?: boolean;
  // THE BROWSER CHECK (#2220): `/web/browser-check.js` before the script and
  // its hidden notice, unless this is false — which only a specification's
  // own response says, as for the footer.
  browserCheck?: boolean;
  // The page's translator for the notices; the ambient request's
  // (`ShellDocument.translator()`) where left out.
  translator?: Json;
}

/**
 * How a shell is sent.
 */
interface ServeOptions {
  // The origins of other listeners the runtime calls, for `connect-src`.
  connect?: string[];
  // Directives beyond `script-src`, `connect-src` and `style-src`, or
  // replacing them; `frame-ancestors` and `base-uri` cannot be.
  csp?: Record<string, string>;
  // THE ORIGINS OF IMAGES THE PAGE LOADS FROM ELSEWHERE (#1300), for
  // `img-src` beside the base policy's `'self' data:`: a client's logo on
  // the sign-in and consent screens, which the browser loads and this
  // service never fetches. Only an https origin is named — anything else
  // given (a path, a wildcard, a scheme alone, http) is dropped, so this
  // door cannot widen `img-src` past the exact origins asked for.
  images?: string[];
  // Compress the document where the request accepts it.
  compress?: boolean;
  // The realm's path prefix, for the rewrite a compressed body needs.
  prefix?: string;
  // AN APPLICATION THAT IS NEVER OPENED BY ANOTHER SITE (Qualys QIDs 531930
  // and 531928, 2026-11-10): the console, the portal and the reports
  // application. `Cross-Origin-Opener-Policy: same-origin-allow-popups`, so a
  // window another site opened cannot keep a reference to it, while the
  // windows it opens itself keep theirs (the console's re-authentication
  // popup, `admin-ui/web_runtime.ts`); not `same-origin`, which would cut
  // that one off as it passes through the sign-in. And
  // `Cross-Origin-Resource-Policy: same-origin`, since no other site embeds
  // the document. NOT for the sign-in screens: a relying party may open
  // those in a popup and read the answer through its opener.
  isolated?: boolean;
}

/**
 * A surface's file as built: the text and its precompressed forms.
 */
interface BuiltFile {
  raw: Buffer;
  br: Buffer | null;
  gzip: Buffer | null;
  // Whether the build wrote it, or `raw` is the placeholder.
  built: boolean;
}

/**
 * The card's stylesheet (`common/public_assets.ts`), whose shells take the
 * realm's sign-in appearance (#717).
 */
const CARD_PATH = '/web/card.css';

/**
 * The page footer's stylesheet (`common/public_assets.ts`).
 */
const FOOTER_PATH = '/web/footer.css';

/**
 * The browser check every shell runs first (#2220, `common/public_assets.ts`).
 */
const CHECK_PATH = '/web/browser-check.js';

/**
 * The default viewport.
 */
const VIEWPORT = 'width=device-width, initial-scale=1';

/**
 * The static surfaces' shell document and file sending. A static utility
 * class; it holds no state.
 */
class ShellDocument {
  /**
   * Escapes text for HTML.
   *
   * @param value - anything
   * @returns the escaped text
   */
  // Per value drawn, so no Entering/Leaving pair — the hot-path exception
  // the code style allows, stated.
  static esc(value: unknown): string {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /**
   * Whether the ambient realm lets one browser hold several signed-in
   * accounts (#561): what `data-sts-accounts` says to the runtime.
   *
   * @returns `authn.multipleAccounts`; false where it cannot be read
   */
  static accountsOn(): boolean {
    log.debug("Entering ShellDocument.accountsOn().");
    let on = false;
    try {
      on = config.value('authn.multipleAccounts') === true;
    } catch (e) {
      // A setting that cannot be read is its default, which is off; the
      // shell is then the one it always was.
      log.debug("Caught in ShellDocument.accountsOn(): " +
                ((e && e.message) || e));
      on = false;
    }
    log.debug("Leaving ShellDocument.accountsOn(). " + on);
    return on;
  }

  /**
   * The ambient realm's sign-in appearance as a shell carries it (#717): its
   * stylesheet and its `<html>` attributes, or nothing for a shell it does
   * not apply to and for a realm that has set nothing.
   *
   * @param spec - the shell being drawn
   * @returns `{ attributes, stylesheet }`
   */
  static brandParts(spec: ShellSpec): { attributes: Array<[string, string]>,
                                        stylesheet: string } {
    log.debug("Entering ShellDocument.brandParts().");
    const none = { attributes: [] as Array<[string, string]>,
                   stylesheet: '' };
    const applies = spec.branded === undefined
      ? (spec.stylesheets || []).some(function (href: string): boolean {
        return String(href).split('?')[0] === CARD_PATH;
      })
      : spec.branded === true;
    if (!applies) {
      log.debug("Leaving ShellDocument.brandParts(). Not a branded shell.");
      return none;
    }
    let out = none;
    try {
      // LAZILY: `branding.ts` draws its preview with this file's escaping
      // and sending, so a require here at load would close a cycle.
      out = require('./branding').shellParts();
    } catch (e) {
      // An appearance that cannot be read draws the shell as it always was.
      log.debug("Caught in ShellDocument.brandParts(): " +
                ((e && (e as Error).message) || e));
      out = none;
    }
    log.debug("Leaving ShellDocument.brandParts(). " +
              (out.stylesheet ? 'Branded.' : 'As always.'));
    return out;
  }

  /**
   * The page footer in the ambient request's language
   * (`common/page_footer.ts`).
   *
   * @returns its markup, or '' where it cannot be drawn
   */
  static footerHtml(): string {
    log.debug("Entering ShellDocument.footerHtml().");
    let out = '';
    try {
      // LAZILY, as `branding.ts` is: the footer reads the page's language
      // through `page_locale.ts`, which a module drawing a shell at load
      // need not have loaded yet.
      out = require('./page_footer').html();
    } catch (e) {
      // A footer that cannot be drawn leaves the shell without one; it must
      // not cost the page.
      log.debug("Caught in ShellDocument.footerHtml(): " +
                ((e && (e as Error).message) || e));
      out = '';
    }
    log.debug("Leaving ShellDocument.footerHtml(). " + out.length);
    return out;
  }

  /**
   * The translator of the ambient request's page (`PageLocale.forPage()`),
   * for a shell's notices (#2220).
   *
   * @param page - optional; the application and person the page is for,
   *   as `PageLocale.forPage()` takes them
   * @returns the translator, or null where none can be had (English)
   */
  static translator(page?: Json): Json {
    log.debug("Entering ShellDocument.translator().");
    let t: Json = null;
    try {
      // LAZILY, as the footer's: `page_locale.ts` need not be loaded by a
      // module drawing a shell at load.
      t = require('./page_locale').forPage(page);
    } catch (e) {
      // A language that cannot be worked out draws the notices in English,
      // which `said()` falls back to; a notice must not cost the page.
      log.debug("Caught in ShellDocument.translator(): " +
                ((e && (e as Error).message) || e));
      t = null;
    }
    log.debug("Leaving ShellDocument.translator(). " +
              (t ? String(t.locale) : 'None.'));
    return t;
  }

  /**
   * One message of a shell's notice, as HTML: the translator's where it has
   * it, else the English given (which is HTML already).
   *
   * @param t - the page's translator, or null
   * @param key - `namespace.key`
   * @param english - the English, as HTML, its parameters already in it
   * @param params - optional; the message's parameters, escaped by `html()`
   * @returns the message as HTML
   */
  // Per notice drawn, so no Entering/Leaving pair — the hot-path exception
  // the code style allows, stated.
  static said(t: Json, key: string, english: string,
              params?: Record<string, unknown>): string {
    return t && typeof t.has === 'function' && t.has(key)
      ? t.html(key, params || {}) : english;
  }

  /**
   * The `lang` and `dir` attributes a notice carries where its language is
   * not the document's.
   *
   * @param t - the page's translator, or null
   * @param spec - the shell being drawn
   * @returns the attributes, with a leading space, or ''
   */
  static languageAttributes(t: Json, spec: ShellSpec): string {
    log.debug("Entering ShellDocument.languageAttributes().");
    const esc = spec.esc || ShellDocument.esc;
    const lang = t && t.lang ? String(t.lang) : '';
    const dir = t && t.dir ? String(t.dir) : '';
    // The LANGUAGE, not the region, decides: an `en-US` notice in an `en`
    // document needs no attribute.
    const own = lang.split('-')[0].toLowerCase();
    const page = String(spec.lang || 'en').split('-')[0].toLowerCase();
    const out = (lang && own !== page ? ' lang="' + esc(lang) + '"' : '') +
      (dir && dir !== (spec.dir || 'ltr') ? ' dir="' + esc(dir) + '"' : '');
    log.debug("Leaving ShellDocument.languageAttributes(). " + out);
    return out;
  }

  /**
   * The link to what this service needs from a browser (#2220), in the
   * page's language.
   *
   * @param t - the page's translator, or null
   * @returns a paragraph holding the link
   */
  static supportLink(t: Json): string {
    log.debug("Entering ShellDocument.supportLink().");
    const out = '<p class="sts-browser-support"><a href="' +
      ShellDocument.esc(WebDocLinks.browserSupport()) +
      '" rel="noopener noreferrer">' +
      ShellDocument.said(t, 'browser.requirements',
                         'What this service needs from a browser') +
      '</a></p>';
    log.debug("Leaving ShellDocument.supportLink().");
    return out;
  }

  /**
   * The notice the browser check shows (#2220), drawn hidden in the page's
   * language: its title, its sentence, the place the check names what is
   * missing, and the link.
   *
   * @param t - the page's translator, or null
   * @param spec - the shell being drawn
   * @returns the markup
   */
  static unsupportedNotice(t: Json, spec: ShellSpec): string {
    log.debug("Entering ShellDocument.unsupportedNotice().");
    // The wrapper carries no class, so `hidden` is not undone by a
    // surface's rule for `.err`.
    const out = '<div id="sts-browser-check" role="alert" hidden' +
      ShellDocument.languageAttributes(t, spec) + '><div class="err"><p>' +
      '<strong>' + ShellDocument.said(t, 'browser.unsupported.title',
        'This browser cannot open this page') + '</strong></p><p>' +
      ShellDocument.said(t, 'browser.unsupported.text', 'This browser ' +
        'lacks features this page needs, so the page cannot be drawn. Use ' +
        'a current version of your browser, or another browser.') +
      '<span id="sts-browser-missing"></span></p>' +
      ShellDocument.supportLink(t) + '</div></div>';
    log.debug("Leaving ShellDocument.unsupportedNotice().");
    return out;
  }

  /**
   * Draws a shell document.
   *
   * @param spec - what it is drawn from
   * @returns the document, ending in a newline
   */
  static document(spec: ShellSpec): string {
    log.debug("Entering ShellDocument.document(). " + spec.title);
    const esc = spec.esc || ShellDocument.esc;
    const refused = spec.refusal !== null && spec.refusal !== undefined;
    const brand = ShellDocument.brandParts(spec);
    const stylesheets = spec.stylesheets.slice();
    if (brand.stylesheet) {
      // After the card's, which it overrides; at the end where a shell
      // links no card.
      const at = stylesheets.findIndex(function (href: string): boolean {
        return href.split('?')[0] === CARD_PATH;
      });
      stylesheets.splice(at >= 0 ? at + 1 : stylesheets.length, 0,
                         brand.stylesheet);
    }
    // EVERY SHELL CARRIES THE FOOTER, drawn here rather than by each surface
    // for `data-sts-accounts`' reason: no shell can forget it. Its runtime
    // draws it again from the facts it carries (`WebFooter.drawnIn()`), so
    // a shell drawn without one gets none from its runtime either.
    const footer = spec.footer === false ? ''
      : ShellDocument.footerHtml();
    const checked = !refused && spec.browserCheck !== false;
    const t = spec.translator || ShellDocument.translator();
    if (footer) {
      stylesheets.push(FOOTER_PATH);
    }
    const attributes = (spec.attributes || []).concat(
      [['data-sts-accounts', ShellDocument.accountsOn() ? 'on' : ''] as
        [string, string]], brand.attributes,
      // THE LEAVING NOTICE'S FACTS (ASVS 5.0.0 3.7.3): this service's other
      // origins and the hosts the realm trusts, each drawn only where it
      // has a value (`common/leaving_notice.ts`), and only on a surface
      // that installs the notice (`spec.leavingNotice`).
      spec.leavingNotice === true ? LeavingNotice.shellAttributes() : []
    ).filter(function (one) {
      return one && one[1];
    }).map(function (one) {
      return ' ' + one[0] + '="' + esc(one[1]) + '"';
    }).join('');
    // EACH SCRIPT TAG CARRIES ITS INTEGRITY AND THIS RESPONSE'S NONCE
    // (ASVS 5.0.0 3.4.3, #2402), drawn through the caller's `ScriptSet`,
    // which the caller hands `policy()` too: the policy is what the set
    // drew, and is never read off the document.
    const scripts = spec.scripts || ScriptIntegrity.scripts();
    const html = '<!DOCTYPE html>\n<html lang="' + esc(spec.lang || 'en') +
      '"' + (spec.dir ? ' dir="' + esc(spec.dir) + '"' : '') + attributes +
      '><head><meta charset="utf-8"><meta name="viewport" content="' +
      esc(spec.viewport || VIEWPORT) + '"><title>' + esc(spec.title) +
      '</title>' + stylesheets.map(function (href) {
        return '<link rel="stylesheet" href="' + esc(href) + '">';
      }).join('') +
      (checked ? scripts.tag(esc(CHECK_PATH),
                             ScriptIntegrity.forPath(CHECK_PATH), true)
               : '') +
      (refused ? '' : scripts.tag(esc(spec.script),
                                  ScriptIntegrity.forPath(spec.script),
                                  true)) +
      '</head><body>' + spec.open +
      (checked ? ShellDocument.unsupportedNotice(t, spec) : '') +
      (refused ? spec.refusal
               : '<noscript' + ShellDocument.languageAttributes(t, spec) +
                 '>' + spec.noscript +
                 (checked ? ShellDocument.supportLink(t) : '') +
                 '</noscript>' + spec.loading) +
      spec.close + footer + '</body></html>\n';
    log.debug("Leaving ShellDocument.document(). " + html.length +
              " characters.");
    return html;
  }

  /**
   * The distinct origins of a list of bases, for `connect-src`.
   *
   * @param bases - absolute URLs, or ''
   * @returns their origins, each once
   */
  static originsOf(bases: string[]): string[] {
    log.debug("Entering ShellDocument.originsOf().");
    const out = (bases || []).filter(Boolean)
      .map(function (one: string): string {
        return new URL(one).origin;
      }).filter(function (one: string, at: number, all: string[]): boolean {
        return all.indexOf(one) === at;
      });
    log.debug("Leaving ShellDocument.originsOf(). " + out.length);
    return out;
  }

  /**
   * The `img-src` a shell names other origins in (#1300): the base policy's
   * `'self' data:` and each https origin given exactly, or nothing to add
   * where none is usable.
   *
   * @param origins - the origins asked for
   * @returns `{ 'img-src': … }`, or an empty object
   */
  static imageSources(origins?: string[]): Record<string, string> {
    log.debug("Entering ShellDocument.imageSources().");
    const named = (origins || []).filter(function (one: string): boolean {
      let url: URL | null = null;
      try {
        url = new URL(String(one));
      } catch (e) {
        log.debug("Caught in ShellDocument.imageSources(): " +
                  ((e && (e as Error).message) || e));
        // Not a URL: named nowhere.
        url = null;
      }
      return !!url && url.protocol === 'https:' && url.origin === one;
    }).filter(function (one: string, at: number, all: string[]): boolean {
      return all.indexOf(one) === at;
    });
    log.debug("Leaving ShellDocument.imageSources(). " + named.length);
    // The base policy's own `img-src` (`common/app.js`), then the origins.
    return named.length ? { 'img-src': ["'self'", 'data:'].concat(named)
                                         .join(' ') } : {};
  }

  /**
   * Starts one response's scripts: the set a caller hands `document()` in
   * its spec and then `policy()` or `serve()`.
   *
   * @returns a set with a fresh nonce
   */
  static scripts(): ScriptIntegrity.Scripts {
    log.debug("Entering ShellDocument.scripts().");
    const out = ScriptIntegrity.scripts();
    log.debug("Leaving ShellDocument.scripts().");
    return out;
  }

  /**
   * The Content-Security-Policy a shell is sent with, through
   * `app.contentSecurityPolicy()`. Its `script-src` is the nonce and the
   * integrity values drawn through `scripts` (`ScriptSet.sources()`), never
   * read off the document and never `'self'` (ASVS 5.0.0 3.4.3). Without a
   * set it admits no script, and says so (STS-CORE-0186).
   *
   * @param app - the express app, for its policy builder
   * @param options - the other listeners' origins and extra directives
   * @param scripts - the set the document was drawn with
   * @returns the header value
   */
  static policy(app: Json, options: ServeOptions | undefined,
                scripts: ScriptIntegrity.Scripts): string {
    log.debug("Entering ShellDocument.policy().");
    const asked = options || {};
    let sources = "'none'";
    if (scripts && typeof scripts.sources === 'function') {
      sources = scripts.sources();
    } else {
      log.error(errorCodes.tag('STS-CORE-0186') + 'script integrity: a ' +
                'shell\'s policy was asked for without the script set it ' +
                'was drawn with, so it admits no script.');
    }
    const directives = Object.assign({
      'script-src': sources,
      'connect-src': ["'self'"].concat(asked.connect || []).join(' '),
      // NO 'unsafe-inline' (2026-11-10, Qualys QID 150207): the console's and
      // the portal's inline styles are rules in their stylesheets now, so a
      // `style=""` an injection got into the markup is not applied. A
      // surface's own `csp` may still set `style-src`.
      'style-src': "'self'"
    }, ShellDocument.imageSources(asked.images), asked.csp || {});
    const out = app.contentSecurityPolicy(directives);
    log.debug("Leaving ShellDocument.policy().");
    return out;
  }

  // A FILE THAT IS NOT THERE IS A 404, NOT THE SHELL (2026-11-30, ASVS 5.0.0
  // 14.2.5). A static surface answers its one document for every path under
  // it, so that a route the browser draws (`/portal/devices`) loads; a path
  // whose last segment has a file extension (`/portal/x.js`, `/admin/a.css`)
  // is not such a route — no surface puts an identifier in the path, they go
  // in the query — and answering it with the HTML shell is the "different,
  // valid file" a web cache deception attack relies on. Such a path is passed
  // on with `next()`, so a real file registered later still answers and
  // anything else gets Express's own 404, the body the root CLAUDE.md keeps.
  // HOT PATH: asked on every shell request, so no Entering/Leaving pair.
  /**
   * Tells whether a path's last segment looks like a file name.
   *
   * @param path - the request's path, its realm prefix already stripped
   * @returns true for `…/name.ext`
   */
  static isFilePath(path: string): boolean {
    const last = String(path || '').split('/').pop() || '';
    return /\.[A-Za-z0-9]{1,10}$/.test(last);
  }

  /**
   * Sends a shell: its policy, `no-store`, and the document, compressed
   * where the surface asks and the request accepts.
   *
   * @param app - the express app, for its policy and its realm rewrite
   * @param req - the request
   * @param res - the response
   * @param html - the document
   * @param scripts - the set `html` was drawn with (its spec's `scripts`)
   * @param options - the policy's origins and directives, and compression
   * @returns nothing
   */
  static serve(app: Json, req: Json, res: Json, html: string,
               scripts: ScriptIntegrity.Scripts,
               options?: ServeOptions): void {
    log.debug("Entering ShellDocument.serve().");
    const asked = options || {};
    res.set('Content-Security-Policy',
            ShellDocument.policy(app, asked, scripts));
    if (asked.isolated) {
      res.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
      res.set('Cross-Origin-Resource-Policy', 'same-origin');
    }
    res.status(HttpStatus.OK).type('text/html').set('Cache-Control',
                                                    'no-store');
    if (!asked.compress) {
      // The realm's prefix goes on the shell's links in `app.js`'s `send()`,
      // as on every page.
      res.send(html);
      log.debug("Leaving ShellDocument.serve(). Uncompressed.");
      return;
    }
    const prefix = asked.prefix || '';
    ShellDocument.sendCompressed(req, res, html, null, function (text) {
      return app.withRealmLinks(text, prefix);
    });
    log.debug("Leaving ShellDocument.serve().");
  }

  // WHICH ENCODING A RESPONSE TAKES (rcbj, 2026-10-05): brotli where the
  // request accepts it, else gzip, else none — `q=0` refuses one.
  /**
   * The content coding to answer a request with.
   *
   * @param header - the request's Accept-Encoding
   * @returns `br`, `gzip` or '' for none
   */
  static acceptedEncoding(header: unknown): string {
    log.debug("Entering ShellDocument.acceptedEncoding().");
    const offered = {};
    String(header || '').split(',').forEach(function (part) {
      const bits = part.trim().split(';');
      const name = bits[0].trim().toLowerCase();
      const q = /q=([0-9.]+)/.exec(bits.slice(1).join(';'));
      if (name) {
        offered[name] = q ? Number(q[1]) : 1;
      }
    });
    const takes = function (name: string): boolean {
      log.debug("Entering takes(). " + name);
      const q = name in offered ? offered[name] : offered['*'];
      log.debug("Leaving takes().");
      return q !== undefined && q > 0;
    };
    const out = takes('br') ? 'br' : (takes('gzip') ? 'gzip' : '');
    log.debug("Leaving ShellDocument.acceptedEncoding(). " +
              (out || 'identity'));
    return out;
  }

  // ONE OF A SURFACE'S FILES, COMPRESSED WHERE THE REQUEST ACCEPTS IT:
  // `packed` is a build's precompressed bytes, used when present; anything
  // else is compressed now, at a level that costs about a millisecond for a
  // stylesheet or a shell. `finish` is what the realm middleware's `send()`
  // does to an HTML string (its links prefixed with the realm's), done here
  // first because compressed bytes pass that override untouched — and NOT
  // done to the plain string, which the override still rewrites.
  /**
   * Sends a surface's file, compressed when the request accepts it; the
   * caller has set its type and caching.
   *
   * @param req - the request
   * @param res - the response
   * @param text - the file as served uncompressed
   * @param packed - precompressed forms (`br`, `gzip`), or null
   * @param finish - what the realm middleware would do to the text, or null
   * @returns nothing
   */
  static sendCompressed(req: Json, res: Json, text: string | Buffer,
                        packed: Json, finish: ((s: string) => string) | null)
                        : void {
    log.debug("Entering ShellDocument.sendCompressed().");
    res.vary('Accept-Encoding');
    const encoding = ShellDocument.acceptedEncoding(
      req.headers && req.headers['accept-encoding']);
    if (!encoding) {
      res.send(text);
      log.debug("Leaving ShellDocument.sendCompressed(). Uncompressed.");
      return;
    }
    let bytes = packed && packed[encoding];
    if (!bytes) {
      const final = Buffer.isBuffer(text) ? text
        : Buffer.from(finish ? finish(text) : text, 'utf8');
      bytes = encoding === 'br'
        ? zlib.brotliCompressSync(final, { params: {
            [zlib.constants.BROTLI_PARAM_QUALITY]: 5,
            [zlib.constants.BROTLI_PARAM_SIZE_HINT]: final.length } })
        : zlib.gzipSync(final, { level: 6 });
    }
    res.set('Content-Encoding', encoding).send(bytes);
    log.debug("Leaving ShellDocument.sendCompressed(). " + encoding + ", " +
              bytes.length + " bytes.");
  }

  // AN OPENAPI DOCUMENT, COMPRESSED WHERE THE REQUEST ACCEPTS IT (GitHub run
  // 44544256231, memory mode). `GET /admin-api/openapi.json` is about 7 MB,
  // and the console fetches it before it sends a form. Over HTTP/2, Chrome
  // sometimes stops delivering such a body to the page part-way — 4 to 5 MB
  // in — although this service has written all of it and closed the stream,
  // and while every other request on the same connection (a small API call,
  // a 1.2 MB console file) is answered in milliseconds. The form then waited
  // for ever, and a person pressing Remove saw nothing happen. Compressed,
  // the document is about 0.5 MB on the wire. Measured with the suite
  // image's Chrome 152 over a docker network, reloading the console and
  // fetching the document through its own runtime: 11 stalls in about 650
  // rounds uncompressed, none in 440 compressed.
  //
  // ONLY FOR A DOCUMENT WITH NO SECRET AND NOTHING A CALLER CHOSE IN IT, which
  // the OpenAPI documents are: BREACH (see the header) needs both in one
  // compressed answer. So it is the caller that decides, by calling this,
  // never a rule about size. It wraps `end()` rather than `send()`, so the
  // answer's model check (`common/response_models.ts`) and the call log read
  // the JSON, and only the bytes handed to the connection are compressed.
  /**
   * Compresses the body this response is about to end with, in the coding
   * the request accepts, and says `Vary: Accept-Encoding` either way. Call
   * it before the answer is sent.
   *
   * @param req - the request
   * @param res - the response, not yet sent
   * @returns nothing
   */
  static compressDocument(req: Json, res: Json): void {
    log.debug("Entering ShellDocument.compressDocument().");
    // A response a test builds by hand has no `vary()`, and nothing to
    // compress: it is read as the JSON it is given.
    if (typeof res.vary !== 'function') {
      log.debug("Leaving ShellDocument.compressDocument(). Not a response.");
      return;
    }
    res.vary('Accept-Encoding');
    const encoding = ShellDocument.acceptedEncoding(
      req.headers && req.headers['accept-encoding']);
    if (!encoding) {
      log.debug("Leaving ShellDocument.compressDocument(). Identity.");
      return;
    }
    const end = res.end;
    res.end = function compressedEnd(chunk?: Json, how?: Json,
                                      cb?: Json): Json {
      log.debug("Entering compressedEnd().");
      res.end = end;
      // A HEAD, a 304 and an answer with no body end with no chunk: theirs
      // is the response's own end, untouched.
      if (chunk === undefined || chunk === null ||
          typeof chunk === 'function' || res.headersSent ||
          res.getHeader('Content-Encoding')) {
        log.debug("Leaving compressedEnd(). Nothing to compress.");
        return end.apply(res, arguments);
      }
      const coding = (typeof how === 'string' ? how
                                              : 'utf8') as BufferEncoding;
      const bytes = Buffer.isBuffer(chunk) ? chunk
        : Buffer.from(String(chunk), coding);
      const packed = encoding === 'br'
        ? zlib.brotliCompressSync(bytes, { params: {
            [zlib.constants.BROTLI_PARAM_QUALITY]: 5,
            [zlib.constants.BROTLI_PARAM_SIZE_HINT]: bytes.length } })
        : zlib.gzipSync(bytes, { level: 6 });
      res.setHeader('Content-Encoding', encoding);
      res.setHeader('Content-Length', String(packed.length));
      log.debug("Leaving compressedEnd(). " + encoding + ", " + bytes.length +
                " bytes as " + packed.length + ".");
      return end.call(res, packed, typeof how === 'function' ? how : cb);
    };
    log.debug("Leaving ShellDocument.compressDocument(). " + encoding + ".");
  }

  /**
   * Reads a surface's built file and the `.br` and `.gz` beside it. A tree
   * that was never built (a checkout) has none: `raw` is then the
   * placeholder, a script that says so.
   *
   * @param dir - the directory the build wrote it in
   * @param name - its file name, `portal-spa.js`
   * @param placeholder - what to serve when it was not built
   * @returns the file and its precompressed forms
   */
  static readFile(dir: string, name: string,
                  placeholder: string): BuiltFile {
    log.debug("Entering ShellDocument.readFile(). " + name);
    const read = function (file: string): Buffer | null {
      log.debug("Entering read(). " + file);
      try {
        const bytes = fs.readFileSync(path.join(dir, file));
        log.debug("Leaving read(). " + bytes.length + " bytes.");
        return bytes;
      } catch (e) {
        // Not built, or that coding was not written: the placeholder, or
        // the coding compressed per request instead.
        log.debug("Caught in read(): " + ((e && e.message) || e));
        log.debug("Leaving read(). None.");
        return null;
      }
    };
    const raw = read(name);
    const out: BuiltFile = {
      raw: raw || Buffer.from(placeholder, 'utf8'),
      br: raw ? read(name + '.br') : null,
      gzip: raw ? read(name + '.gz') : null,
      built: !!raw
    };
    log.debug("Leaving ShellDocument.readFile(). " +
              (out.built ? 'Built.' : 'Not built; the placeholder.'));
    return out;
  }

  /**
   * Sends a surface's built file: its type, `no-cache` (a new build is
   * picked up on the next load, with no version in the address), and the
   * coding the request accepts.
   *
   * @param req - the request
   * @param res - the response
   * @param file - `readFile()`'s answer
   * @param type - its media type, `application/javascript`
   * @returns nothing
   */
  static sendFile(req: Json, res: Json, file: BuiltFile, type: string): void {
    log.debug("Entering ShellDocument.sendFile().");
    res.set('Cache-Control', 'no-cache').type(type);
    ShellDocument.sendCompressed(req, res, file.raw,
                                 { br: file.br, gzip: file.gzip }, null);
    log.debug("Leaving ShellDocument.sendFile().");
  }
}

export = ShellDocument;
