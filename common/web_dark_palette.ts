// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_dark_palette.ts
//
// ---------------------------------------------------------------------------
// THE DARK PALETTE A PAGE CARRIES WHEN A REALM SET NOTHING (#1324).
//
// `prefers-color-scheme: dark` is a media query, and a media query adds no
// specificity: an unconditional `:root` rule in `/web/theme.css`, linked
// after this block, wins over a dark rule that came first. So the DEFAULT
// dark colours live here, inside the stylesheets a page already links
// (`/web/card.css`, the portal's, the sign-out page's), and a realm that
// set nothing still darkens. Linking `/web/theme.css` for every realm would
// have changed the shells `tests/branding.js` A2 holds byte for byte.
//
// THE STRING IS FROZEN. A `web_` module may require only other `web_`
// modules (`tests/console_web_bundle.js` A2), so this file cannot ask
// `common/branding.ts` to build it, and `branding.ts` cannot require a
// `web_` module back: the browser bundle and the server would share a
// cycle. `Branding.darkDefaultBlock()` rebuilds this text from the same
// defaults and the same derivation, and `tests/branding.js` holds the two
// equal. A change to either that does not change the other fails there.
//
// The fourteen properties are the light palette's, in `palette()`'s order.
// Derived tones are what that derivation produces for accent `#8b93e6`,
// page `#121218`, card `#1e1e2a` and text `#e8e8f2`: text on the card
// 13.54:1, the accent 5.82:1, black on the accent 7.41:1. `#7c86e0` was
// the tighter accent and sits under 5:1, so it is not the default.
// ---------------------------------------------------------------------------

/**
 * The default dark palette, as one stylesheet rule. A static utility class
 * so a `web_` module keeps the shape the others have.
 */
class WebDarkPalette {
  /**
   * Appended to a surface's stylesheet. Not passed through `themed()`: the
   * hexes here are the dark defaults, and `themed()` would rewrite a light
   * literal it happened to share.
   */
  static readonly BLOCK =
    '@media (prefers-color-scheme: dark){:root{color-scheme:dark;' +
    '--sts-accent:#8b93e6;--sts-on-accent:#000000;--sts-page:#121218;' +
    '--sts-card:#1e1e2a;--sts-text:#e8e8f2;--sts-muted:#a9a9b4;' +
    '--sts-faint:#9b9ba6;--sts-dim:#b8b8c2;--sts-border:#444450;' +
    '--sts-rule:#2c2c38;--sts-tint:#242430;--sts-tint-2:#2c2c38;' +
    '--sts-bad:#ff8a80;--sts-good:#69f0ae}}';
}

export = WebDarkPalette;
