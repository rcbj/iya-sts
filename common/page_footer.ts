// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: page_footer.ts
//
// ---------------------------------------------------------------------------
// THE FOOTER AS THE SERVER DRAWS IT (rcbj, 2026-11-14).
//
// `common/web_footer.ts` is the markup and the stylesheet; this is the
// server's half: the version and the build line from `common/version.js` —
// the one source every surface that draws a version reads
// (`tests/version.js`) — the current year, and the page's translator. Two
// callers draw with it:
//
//   * `common/shell_document.ts`, for EVERY static surface's shell: the
//     console, the portal, the reports application, the front door, the
//     sign-in screens and their steps, consent, the sign-out, GNAP's
//     interaction pages, the federation pages and the protocol families'
//     description pages. Each runtime draws it again from the facts the
//     shell's footer carries (`WebFooter.drawnIn()`).
//   * `common/error_page.ts`, the server-drawn error page, which runs no
//     script and carries it as markup.
//
// WHAT HAS NO FOOTER, AND WHY. A specification's endpoint is never converted
// (the root CLAUDE.md), and its documents are not this service's pages to
// furnish: the auto-POST forms (WS-Federation's sign-in response,
// `response_mode=form_post`, the SAML 2.0 HTTP POST binding and SAML 1.1's
// Browser/POST profile), the OP iframe at `/oauth2/check_session` (framed by
// a relying party, its one inline script admitted by hash), the federation
// fragment page, and the RFC 4559 exchange's own responses at
// `/authn/spnego` (`kerberos/spnego_authn.ts` turns its footer off). None
// of the first five is drawn through either caller above, so none has one;
// the last is a shell, and says so. Machine answers (JSON, XML, a JWT) are
// not pages. The embedded debugger (`debugger/`) is on a listener and an
// origin of its own with pages of its own, and the companion is not part
// of the service.
//
// THE BUILD ONLY WHERE IT MAY BE SHOWN (#2142, ASVS 5.0.0 13.4.6). Every
// shell and error page is served to anybody, the console's included, so in
// product (`mode.publishesBuildDetail()`) the facts carry no version and no
// build line, and the footer draws no version line. The console draws it
// again from its shell answer once an administrator is signed in
// (`WebFooter.drawnIn()`'s `known`).
//
// A LIBRARY (rule 3): `helpers`, `version`, `mode` and `page_locale`, which
// are leaves here; it registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import version = require('./version');
import mode = require('./mode');
import config = require('./config');
import PageLocale = require('./page_locale');
import WebFooter = require('./web_footer');

const { log } = helpers;

type Json = any;

/**
 * The server's half of the footer. A static utility class; it holds no
 * state.
 */
class PageFooter {
  /**
   * The facts the footer draws: the version and its build line, as
   * `common/version.js` reads them — both empty where the build may not be
   * shown (#2142) — and the year.
   *
   * @param now - optional; the time, now when left out
   * @returns `{ version, buildInfo, year }`
   */
  static facts(now?: Date): { version: string, buildInfo: string,
                              year: string } {
    log.debug("Entering PageFooter.facts().");
    const v = version.load();
    const shown = mode.publishesBuildDetail();
    const out = { version: shown ? String(v.version || '') : '',
                  buildInfo: shown ? String(version.buildInfo(v) || '') : '',
                  year: String((now || new Date()).getUTCFullYear()) };
    log.debug("Leaving PageFooter.facts(). " + out.version);
    return out;
  }

  /**
   * Whether the ambient realm draws the footer — not where it set
   * `branding.hideProduct` (#3010). A setting that cannot be read
   * draws it, the default.
   *
   * @returns whether a footer is drawn
   */
  static shown(): boolean {
    log.debug("Entering PageFooter.shown().");
    let hidden = false;
    try {
      hidden = config.value('branding.hideProduct') === true;
    } catch (e) {
      log.debug("Caught in PageFooter.shown(): " +
                ((e && (e as Error).message) || e));
      hidden = false;
    }
    log.debug("Leaving PageFooter.shown(). " + !hidden);
    return !hidden;
  }

  /**
   * The footer's markup, in the page's language.
   *
   * @param t - optional; the page's translator, the ambient request's when
   *   left out
   * @returns the `<footer>` element
   */
  static html(t?: Json): string {
    log.debug("Entering PageFooter.html().");
    // NO FOOTER AT ALL WHERE THE REALM LEAVES THE PRODUCT OUT (#3010):
    // not an empty one, so nothing on the page — the markup, its facts,
    // the `/web/footer.css` link a shell adds only beside a footer — names
    // the product, and a runtime, which draws a footer only where its
    // shell drew one (`WebFooter.drawnIn()`), draws none either.
    if (!PageFooter.shown()) {
      log.debug("Leaving PageFooter.html(). The realm hides it.");
      return '';
    }
    let translator = t || null;
    if (!translator) {
      try {
        translator = PageLocale.forPage();
      } catch (e) {
        // A language that cannot be worked out draws the footer in English,
        // which `WebFooter.word()` falls back to; a footer must not cost a
        // page.
        log.debug("Caught in PageFooter.html(): " +
                  ((e && (e as Error).message) || e));
        translator = null;
      }
    }
    const out = WebFooter.html(translator, PageFooter.facts());
    log.debug("Leaving PageFooter.html().");
    return out;
  }
}

export = PageFooter;
