// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_localized.ts
//
// ---------------------------------------------------------------------------
// WHICH TRANSLATION A PAGE SHOWS (#1329).
//
// The consent screen, the sign-in pages and GNAP's approval page redraw
// from the view they already hold when the language chooser changes. The
// view carries every translation (`{ tag, text }` or `{ tag, uri }`) and
// this module picks one. A server-side pick into the old string would be
// the language the page was first drawn in, for the rest of its life.
//
// The match is the page's own chain, most specific first, and then one
// softer step: a stored tag of the page locale's language and script, and
// only when that language is already in the chain. A region the page names
// wins over a stored tag that names none. A stored tag that names a
// different region does not — `fr-CA` is not French for `fr-FR`, and `en-US`
// is not English for a page whose tag is `en` (maximising `en` guesses a
// region; the tag itself names none). Nothing outside the chain is shown,
// and nothing is invented. The untagged string is the caller's fallback.
//
// A `web_` MODULE: it requires only `web_locale` and logs nothing. It runs
// in a browser, and in node where `tests/web_surfaces.js` draws it. No
// Entering/Leaving lines — the browser exemption, and every redraw of every
// scope row passes through here.
// ---------------------------------------------------------------------------

import WebLocale = require('./web_locale');

interface LocalizedRow {
  tag?: string;
  text?: string;
  uri?: string;
}

interface PageLanguage {
  negotiated?: { locale?: string; chain?: string[] };
}

interface Held {
  tag: string;
  value: string;
  language: string;
  script: string;
  explicitRegion: string;
}

/**
 * Picks one translation for the page's language. A static utility class.
 */
class WebLocalized {
  /**
   * The text of the translation the page's language matches, or ''.
   *
   * @param rows - `{ tag, text }`
   * @param t - the page's translator
   * @returns the text, or ''
   */
  static text(rows: LocalizedRow[] | null | undefined,
              t: PageLanguage | null | undefined): string {
    return WebLocalized.value(rows, t, 'text');
  }

  /**
   * The URI of the translation the page's language matches, or ''.
   *
   * @param rows - `{ tag, uri }`
   * @param t - the page's translator
   * @returns the URI, or ''
   */
  static uri(rows: LocalizedRow[] | null | undefined,
             t: PageLanguage | null | undefined): string {
    return WebLocalized.value(rows, t, 'uri');
  }

  /**
   * The value the page's language matches.
   *
   * @param rows - the translations
   * @param t - the page's translator
   * @param field - `text` or `uri`
   * @returns the value, or ''
   */
  static value(rows: LocalizedRow[] | null | undefined,
               t: PageLanguage | null | undefined,
               field: 'text' | 'uri'): string {
    const negotiated = t && t.negotiated ? t.negotiated : {};
    const locale = WebLocale.canonical(negotiated.locale || '');
    const chain = Array.isArray(negotiated.chain) ? negotiated.chain : [];
    const candidates: string[] = [];
    [locale].concat(chain).forEach(function (tag) {
      const canonical = WebLocale.canonical(tag);
      if (canonical && candidates.indexOf(canonical) < 0) {
        candidates.push(canonical);
      }
    });
    if (!candidates.length || !Array.isArray(rows)) {
      return '';
    }
    const held: Held[] = [];
    rows.forEach(function (row) {
      const tag = WebLocale.canonical(row && row.tag);
      const value = String(row && row[field] || '');
      if (!tag || !value) {
        return;
      }
      let parts: { language: string; script: string; explicitRegion: string };
      try {
        parts = WebLocale.partsOf(tag);
      } catch (e) {
        // Not a tag Intl.Locale takes: it cannot match a page.
        return;
      }
      held.push({ tag: tag, value: value, language: parts.language,
                  script: parts.script || '',
                  explicitRegion: parts.explicitRegion || '' });
    });
    let exact: Held | undefined;
    candidates.some(function (want) {
      exact = held.filter(function (row) {
        return row.tag === want;
      })[0];
      return !!exact;
    });
    if (exact) {
      return exact.value;
    }
    const pageTag = locale || candidates[0];
    let page: { language: string; script: string; explicitRegion: string };
    try {
      const parts = WebLocale.partsOf(pageTag);
      page = { language: parts.language, script: parts.script || '',
               explicitRegion: parts.explicitRegion || '' };
    } catch (e) {
      // The page's own tag is not one Intl.Locale takes.
      return '';
    }
    let languageInChain = false;
    candidates.forEach(function (tag) {
      try {
        const parts = WebLocale.partsOf(tag);
        if (parts.language === page.language &&
            (parts.script || '') === page.script) {
          languageInChain = true;
        }
      } catch (e) {
        // A candidate that is not a tag cannot carry the language.
      }
    });
    if (!languageInChain) {
      return '';
    }
    const same = held.filter(function (row) {
      return row.language === page.language && row.script === page.script;
    });
    const regional = page.explicitRegion
      ? same.filter(function (row) {
        return row.explicitRegion === page.explicitRegion;
      })[0] : undefined;
    if (regional) {
      return regional.value;
    }
    const bare = same.filter(function (row) {
      return !row.explicitRegion;
    })[0];
    return bare ? bare.value : '';
  }
}

export = WebLocalized;
