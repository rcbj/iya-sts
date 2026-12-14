// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: public_assets.ts
//
// ---------------------------------------------------------------------------
// THE FILES EVERY STATIC PUBLIC SURFACE SHARES, UNDER `/web` (#570,
// 2026-10-12).
//
// rcbj's decision 3 on #570 is that the browser translates: a static surface
// negotiates its language and formats its messages itself, from the catalogs
// in `common/locales/` served as STATIC JSON. And the public surfaces are
// drawn with the sign-in screen's card, which a static page links as a
// stylesheet rather than carrying inline. So this module serves:
//
//   GET /favicon.ico                        the service's icon
//                                           (`faviconFile()`).
//   GET /web/card.css                       `WebCardCss`: the card, and the
//                                           chooser's rules
//   GET /web/footer.css                     `WebFooter`: the page footer
//                                           every shell draws
//   GET /web/browser-check.js               the ES5 check every shell runs
//                                           before its bundle (#2220,
//                                           `web_browser_check.ts`)
//   GET /web/locales/catalogs.json          the catalog index: which
//                                           catalogs exist, their status, and
//                                           what the chooser offers
//   GET /web/locales/<ns>/<catalog>.json    one namespace's messages in one
//                                           catalog, as `common/i18n.ts`
//                                           loaded them
//
// WHY `/web`, AND WHY ON EVERY LISTENER. The files belong to no one
// application: the front door, the sign-in service, consent (an
// authorization server page) and the sign-out each draw with them, and a
// listener that answers any of those must answer these. So `/web` is, with
// `/healthcheck`, a prefix `common/hosted_applications.js` answers EVERYWHERE,
// and a row `local` in `common/cell_placement.ts`: every cell answers it the
// same. They are public — every catalog is shipped text, the console's and
// the portal's included — and carry nothing about a request.
//
// NOTHING IS READ FROM DISK BY A REQUESTED NAME. A catalog file is answered
// from what `common/i18n.ts` already loaded, and only for a namespace and a
// catalog it knows; anything else is a 404 (`STS-I18N-0012`). A known
// namespace with no file for a known catalog — a regional overlay that
// differs nowhere there — is `{}`, which is the truth, and the browser's
// chain falls through to the base and to English as the server's does.
//
// CACHING BY BUILD: an address carrying `?v=` equal to this build's
// identifier (`common/version.js`'s `buildKey()` since #2142, a random key
// stamped per build where it was `buildId()`; the shell's `data-sts-build`)
// is the same bytes for the life of the build, so it is
// `public, max-age=31536000, immutable`; any other is `no-cache`, revalidated
// by its ETag. A new build is a new identifier, so a browser never holds a
// stale catalog past a deploy. **IT WAS THE VERSION UNTIL #1298**, when the
// version stopped carrying a build number for a day: every build of 1.0.0 was
// 1.0.0, and keyed by that, a rebuild's corrected words would sit behind a
// year-long `immutable` the browser had already been told to trust. It stays
// the build since #1317 brought the number back, because a release build
// NAMES its number, and two builds of `1.0.0.0` must not share an address.
// Compressed where the request accepts it (`ShellDocument.sendCompressed()`):
// static text with no secret beside it, which BREACH needs.
//
// A ROUTE MODULE (rule 1) on #50's R2 pattern: `common/protocol_stack.ts`
// builds it and calls `registerRoutes(app)` just after the front door's.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import i18n = require('./i18n');
import errorCodes = require('./error_codes');
import version = require('./version');
import mode = require('./mode');
import ShellDocument = require('./shell_document');
import ScriptIntegrity = require('./script_integrity');
import WebCardCss = require('./web_card_css');
import WebFooter = require('./web_footer');
import HttpStatus = require('./http_status');

type Json = any;

interface PublicAssetsDeps {
  log: typeof helpers.log;
  i18n: typeof i18n;
  errorCodes: typeof errorCodes;
  version: typeof version;
}

/**
 * The paths this module answers.
 */
const PATHS = {
  favicon: '/favicon.ico',
  card: '/web/card.css',
  footer: '/web/footer.css',
  browserCheck: '/web/browser-check.js',
  index: '/web/locales/catalogs.json',
  catalog: '/web/locales/:ns/:file'
};

/**
 * How long a versioned address is kept: a year, the most RFC 9111 allows a
 * cache to be told usefully.
 */
const IMMUTABLE = 'public, max-age=31536000, immutable';

/**
 * The shared static files of the public surfaces: the card and the
 * catalogs.
 */
class PublicAssets {
  /**
   * The paths this module answers.
   */
  static readonly PATHS = PATHS;
  // The icon's bytes, read at its first request (`faviconFile()`).
  private favicon: Json = null;
  // The browser check as built, read at its first request (#2220).
  private check: Json = null;

  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: PublicAssetsDeps) {
    deps.log.debug("Entering PublicAssets.constructor().");
    deps.log.debug("Leaving PublicAssets.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): PublicAssetsDeps {
    helpers.log.debug("Entering PublicAssets.defaultDeps().");
    helpers.log.debug("Leaving PublicAssets.defaultDeps().");
    return { log: helpers.log, i18n: i18n, errorCodes: errorCodes,
             version: version };
  }

  /**
   * The Cache-Control a request's address earns: for good when it names
   * this build, revalidated otherwise.
   *
   * @param req - the request
   * @returns the header value
   */
  cachingFor(req: Json): string {
    const { log, version } = this.deps;
    log.debug("Entering PublicAssets.cachingFor().");
    const asked = req && req.query && typeof req.query.v === 'string'
      ? req.query.v : '';
    const out = asked && asked === String(version.buildKey())
      ? IMMUTABLE : 'no-cache';
    log.debug("Leaving PublicAssets.cachingFor(). " + out);
    return out;
  }

  /**
   * The catalog index as the browser reads it: the source, every catalog's
   * tag, names, status and base, and the locales the chooser offers.
   *
   * @returns the index
   */
  index(): Json {
    const { log, i18n, version } = this.deps;
    log.debug("Entering PublicAssets.index().");
    const out = {
      source: i18n.SOURCE,
      // Empty where the build may not be shown (#2142): anybody reads this.
      version: mode.publishesBuildDetail() ? String(version.load().version)
                                           : '',
      catalogs: i18n.catalogs(),
      offered: i18n.offered()
    };
    log.debug("Leaving PublicAssets.index(). " + out.catalogs.length +
              " catalog(s).");
    return out;
  }

  /**
   * One namespace's messages in one catalog, or null for a namespace, a
   * catalog or a file name this service does not have.
   *
   * @param ns - the namespace, as requested
   * @param file - `<catalog>.json`, as requested
   * @returns the messages, or null
   */
  catalog(ns: unknown, file: unknown): Json {
    const { log, i18n } = this.deps;
    log.debug("Entering PublicAssets.catalog().");
    const name = String(ns || '');
    const m = /^([A-Za-z0-9-]{1,64})\.json$/.exec(String(file || ''));
    const known = i18n.namespaces().indexOf(name) >= 0 && !!m &&
      i18n.catalogs().some(function (info: Json): boolean {
        return info.tag === m[1];
      });
    // EVERY CONSOLE NAMESPACE IN ONE FILE (#1333): 88 namespaces and a chain
    // of two languages would be 176 requests, so `console-all` is what
    // `catalogData()` gives the console, one language at a time.
    if (name === 'console-all' && m && i18n.catalogs().some(
      function (info: Json): boolean {
        return info.tag === m[1];
      })) {
      const merged = i18n.catalogData({ locale: m[1], chain: [m[1]], catalog: m[1],
        direction: 'ltr', matched: true }, 'console')
        .catalogs[m[1]];
      log.debug("Leaving PublicAssets.catalog(). All of the console's.");
      return merged;
    }
    const out = known ? i18n.messagesOf(name, m[1]) : null;
    log.debug("Leaving PublicAssets.catalog(). " +
              (out ? Object.keys(out).length + " message(s)." : 'Unknown.'));
    return out;
  }

  /**
   * Sends JSON, cached by version and compressed where accepted.
   *
   * @param req - the request
   * @param res - the response
   * @param body - the JSON
   * @returns nothing
   */
  sendJson(req: Json, res: Json, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering PublicAssets.sendJson().");
    res.status(HttpStatus.OK).type('application/json')
       .set('Cache-Control', this.cachingFor(req));
    ShellDocument.sendCompressed(req, res, JSON.stringify(body), null, null);
    log.debug("Leaving PublicAssets.sendJson().");
  }

  /**
   * The service's icon, read once. It is the square mark of `docs/logo.png` at
   * 16, 24, 32, 48 and 64 pixels, with the logo's off-white made transparent.
   *
   * @returns `ShellDocument.readFile()`'s `{ raw, built }`
   */
  private faviconFile(): Json {
    this.deps.log.debug("Entering PublicAssets.faviconFile().");
    if (!this.favicon) {
      this.favicon = ShellDocument.readFile(__dirname, 'favicon.ico', '');
    }
    this.deps.log.debug("Leaving PublicAssets.faviconFile().");
    return this.favicon;
  }

  /**
   * The browser check every shell runs first (#2220), as the image build
   * wrote it (`common/browser-check.js`), read once. A tree that was never
   * built has none, and answers a script that checks nothing: the page then
   * runs its bundle as it did before the check existed.
   *
   * @returns `ShellDocument.readFile()`'s `{ raw, br, gzip, built }`
   */
  private checkFile(): Json {
    this.deps.log.debug("Entering PublicAssets.checkFile().");
    if (!this.check) {
      this.check = ShellDocument.readFile(__dirname, 'browser-check.js',
        '// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC\n' +
        '// SPDX-License-Identifier: BUSL-1.1\n' +
        '// Not built: build-typescript.sh writes this file.\n');
    }
    this.deps.log.debug("Leaving PublicAssets.checkFile(). " +
                        (this.check.built ? 'Built.' : 'The placeholder.'));
    return this.check;
  }

  /**
   * Registers the six routes; `common/protocol_stack.ts` calls it.
   *
   * @param app - the shared express app
   * @returns nothing
   */
  registerRoutes(app: Json): void {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering PublicAssets.registerRoutes().");
    // THE ADDRESS A BROWSER ASKS BY ITSELF, on every origin and for every page,
    // so /admin, /portal, /report and the sign-in screens all have it with no
    // change to a shell (`tests/web_foundation.js` holds a shell's bytes). It
    // is not versioned, so it is kept for a day rather than for good.
    app.get(PATHS.favicon, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.favicon + ".");
      const file = self.faviconFile();
      if (!file.built) {
        errorCodes.mark(res, 'STS-CORE-0166');
        res.status(HttpStatus.NOT_FOUND).type('text/plain').set('Cache-Control',
          'no-store')
           .send('There is no icon.');
        log.debug("Leaving GET " + PATHS.favicon + ". Not in this image.");
        return;
      }
      res.status(HttpStatus.OK).type('image/x-icon')
         .set('Cache-Control', 'public, max-age=86400').send(file.raw);
      log.debug("Leaving GET " + PATHS.favicon + ".");
    });
    app.get(PATHS.card, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.card + ".");
      res.status(HttpStatus.OK).type('text/css')
         .set('Cache-Control', self.cachingFor(req));
      ShellDocument.sendCompressed(req, res, WebCardCss.CARD_CSS, null, null);
      log.debug("Leaving GET " + PATHS.card + ".");
    });
    app.get(PATHS.footer, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.footer + ".");
      res.status(HttpStatus.OK).type('text/css')
         .set('Cache-Control', self.cachingFor(req));
      ShellDocument.sendCompressed(req, res, WebFooter.CSS, null, null);
      log.debug("Leaving GET " + PATHS.footer + ".");
    });
    // THE BROWSER CHECK (#2220): `no-cache` as every surface's script is
    // (`ShellDocument.sendFile()`), so a new build is picked up on the next
    // load; compressed where the request accepts it.
    // ITS BYTES, FOR THE INTEGRITY VALUE THE SHELL'S TAG CARRIES (ASVS 5.0.0
    // 3.4.3, #2402): the same file this route serves.
    ScriptIntegrity.register(PATHS.browserCheck, function () {
      return self.checkFile().raw;
    });
    app.get(PATHS.browserCheck, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.browserCheck + ".");
      ShellDocument.sendFile(req, res, self.checkFile(),
                             'application/javascript');
      log.debug("Leaving GET " + PATHS.browserCheck + ".");
    });
    app.get(PATHS.index, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.index + ".");
      self.sendJson(req, res, self.index());
      log.debug("Leaving GET " + PATHS.index + ".");
    });
    app.get(PATHS.catalog, function (req: Json, res: Json) {
      log.debug("Entering GET " + PATHS.catalog + ".");
      const found = self.catalog(req.params && req.params.ns,
                                 req.params && req.params.file);
      if (!found) {
        errorCodes.mark(res, 'STS-I18N-0012');
        res.status(HttpStatus.NOT_FOUND).type('text/plain').set('Cache-Control',
          'no-store')
           .send('There is no such catalog file.');
        log.debug("Leaving GET " + PATHS.catalog + ". Not found.");
        return;
      }
      self.sendJson(req, res, found);
      log.debug("Leaving GET " + PATHS.catalog + ".");
    });
    log.debug("Leaving PublicAssets.registerRoutes().");
  }
}

const slot = new InstanceSlot<PublicAssets>(
  'common/public_assets',
  () => new PublicAssets(PublicAssets.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as every module on R2's pattern does.
slot.buildNowUnlessDeferred();

/**
 * The shared static files of the public surfaces (#570).
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  index: slot.forward('index'),
  catalog: slot.forward('catalog'),
  PublicAssets: PublicAssets,
  PATHS: PATHS,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: PublicAssets): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or
   * `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin()
};
