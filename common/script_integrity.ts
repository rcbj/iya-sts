// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: script_integrity.ts
//
// ===========================================================================
// A PAGE'S SCRIPTS ARE NAMED BY THEIR HASH AND A NONCE, NOT BY THE ORIGIN
// (ASVS 5.0.0 3.4.3, #2402, 2026-12-01).
//
// Every page this service draws that runs a script — the static surfaces'
// shells (`shell_document.ts`) and the server-drawn pages with one named
// script (the four auto-post forms and the fragment page) — was sent
// `script-src 'self'`, which admits ANY script this origin serves: another
// surface's bundle, a future route that answers script-shaped text. Level 3
// asks for a policy per response, with nonces or hashes.
//
// **WHAT A PAGE IS SENT NOW**: each `<script>` tag carries
//
//   * `integrity="sha384-<base64>"` — the SHA-384 of the exact bytes the
//     script's route serves, so the browser refuses a script that is not
//     those bytes (Subresource Integrity), and a CSP Level 3 browser admits
//     it by that hash;
//   * `nonce="<128 random bits>"` — fresh per response;
//
// and the policy's `script-src` is that nonce and those hashes. Neither
// `'self'` nor `'strict-dynamic'` is in it.
//
// **THE POLICY IS BUILT FROM WHAT THE CODE DREW, NEVER FROM THE OUTPUT.** A
// page's script tags are drawn through a `ScriptSet` (`scripts()`), which
// holds the response's nonce and records each integrity value it draws; the
// policy is `ScriptSet.sources()`. The first version parsed the finished
// document for `<script nonce integrity>` instead, and those documents carry
// a caller's values (a RelayState, a `state`, a `wctx`, a `redirect_uri`):
// one escaping slip anywhere would have let injected markup carrying a
// nonce or a hash of its own authorise itself, and CSP would no longer be
// the backstop for that slip. A shell drawn as a string and sent later
// (`shell_document.ts`) is matched to its `ScriptSet` by the exact document
// (`bind()`, `boundTo()`), a bounded record the drawing made; a document no
// drawing bound admits no script at all (`'none'`).
//
// **WHY BOTH, AND WHY NOT `'self'` AS THE FALLBACK.** A hash source admits an
// EXTERNAL script only in CSP Level 3 browsers that match it against the
// tag's `integrity` (Chrome 59, Safari 15.4, Firefox 115); this service's
// floor is ECMAScript 2022 (`docs/v1.2.0/browser-requirements.md`), which
// Firefox 93 to 114 meet without that matching. A nonce is CSP Level 2 and
// admits an external script in every browser in the floor, so it is the
// fallback — and unlike `'self'` it admits only the tags this response drew.
// `'self'` beside a hash would admit every script on the origin again, in
// every browser, which is the policy this replaces. `'strict-dynamic'` is
// not needed (no bundle inserts a script) and WebKit had a defect matching
// it against SRI (bug 270784).
//
// **THE BYTES ARE THE ROUTE'S OWN.** A surface registers the loader its
// script route already serves from (`register()`), so the hash is of what is
// served — the built bundle, or the placeholder a tree that was never built
// serves — and a constant script is hashed from the same constant. A script
// with no registered bytes is drawn with the nonce alone and logged under
// STS-CORE-0185: it still runs, and the log says which.
//
// A static utility class with a module-level registry and cache: the bytes a
// route serves are fixed for the life of the process (a new build is a new
// image), so a hash is computed once per bytes.
// ===========================================================================

import helpers = require('./helpers');
import stsCrypto = require('./crypto');
import errorCodes = require('./error_codes');

const { log } = helpers;

type Bytes = string | Buffer;

// path → the loader of the bytes that path serves.
const loaders = new Map<string, () => Bytes | null>();
// string → its hash; a Buffer's in a WeakMap, so a replaced file is dropped.
const textHashes = new Map<string, string>();
const bufferHashes = new WeakMap<Buffer, string>();
// The paths whose missing bytes were reported, so each is said once.
const reported = new Set<string>();

const NONCE_BITS = 128;
// The only shape an integrity value this module computed can have; anything
// else handed to `ScriptSet.tag()` is neither drawn nor admitted.
const INTEGRITY = /^sha384-[A-Za-z0-9+/]+={0,2}$/;
// Documents drawn and bound to their scripts, oldest first, until they are
// sent: bounded, so a document drawn and never sent costs nothing for long.
const BOUND_LIMIT = 512;

/**
 * The scripts one response draws: its nonce, and the integrity value of
 * every tag drawn through it. `sources()` is the `script-src` for exactly
 * those.
 */
class ScriptSet {
  readonly nonce: string;
  private readonly hashes: string[] = [];
  private drawn = 0;

  constructor(nonce: string) {
    this.nonce = nonce;
  }

  /**
   * Draws a script tag carrying its integrity value and this response's
   * nonce, `<script src="…"[ defer] integrity="…" nonce="…"></script>`, and
   * records the integrity value for the policy.
   *
   * @param src - the root-relative path, already escaped where it must be
   * @param integrity - `of()`'s or `forPath()`'s answer; '' draws none
   * @param defer - whether the tag is deferred
   * @returns the tag
   */
  tag(src: string, integrity: string, defer?: boolean): string {
    log.debug("Entering ScriptSet.tag(). " + src);
    const usable = INTEGRITY.test(String(integrity || ''));
    if (usable && this.hashes.indexOf(integrity) < 0) {
      this.hashes.push(integrity);
    }
    this.drawn += 1;
    const out = '<script src="' + src + '"' + (defer ? ' defer' : '') +
      (usable ? ' integrity="' + integrity + '"' : '') +
      ' nonce="' + this.nonce + '"></script>';
    log.debug("Leaving ScriptSet.tag().");
    return out;
  }

  /**
   * Returns the `script-src` value for the tags drawn through this set: the
   * nonce and each integrity value once, in the order drawn; `'none'` where
   * nothing was drawn.
   *
   * @returns the directive's value
   */
  sources(): string {
    log.debug("Entering ScriptSet.sources().");
    if (!this.drawn) {
      log.debug("Leaving ScriptSet.sources(). None drawn.");
      return "'none'";
    }
    const out = ["'nonce-" + this.nonce + "'"].concat(
      this.hashes.map(function (one) {
        return "'" + one + "'";
      })).join(' ');
    log.debug("Leaving ScriptSet.sources(). " + this.hashes.length +
              " hash(es).");
    return out;
  }

  /**
   * Records that `html` is the document these scripts were drawn into, for a
   * sender that is handed the document alone (`ScriptIntegrity.boundTo()`).
   *
   * @param html - the finished document
   * @returns the document, unchanged
   */
  bind(html: string): string {
    log.debug("Entering ScriptSet.bind().");
    bound.delete(html);
    bound.set(html, this);
    while (bound.size > BOUND_LIMIT) {
      const oldest = bound.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      bound.delete(oldest);
    }
    log.debug("Leaving ScriptSet.bind().");
    return html;
  }
}

const bound = new Map<string, ScriptSet>();

class ScriptIntegrity {
  /**
   * Records where the bytes a script path serves come from.
   *
   * @param scriptPath - the root-relative path, `/authn/signin.js`
   * @param loader - answers the bytes the path's route sends
   */
  static register(scriptPath: string, loader: () => Bytes | null): void {
    log.debug("Entering ScriptIntegrity.register(). " + scriptPath);
    loaders.set(String(scriptPath).split('?')[0], loader);
    log.debug("Leaving ScriptIntegrity.register().");
  }

  // HOT PATH: once per script tag drawn. No Entering/Leaving pair — one
  // would drown the log.
  /**
   * Returns the Subresource Integrity value of some bytes: `sha384-` and the
   * base64 of their SHA-384.
   *
   * @param bytes - the script's bytes, or its text as UTF-8
   * @returns the integrity value
   */
  static of(bytes: Bytes): string {
    if (Buffer.isBuffer(bytes)) {
      const held = bufferHashes.get(bytes);
      if (held) {
        return held;
      }
      const made = 'sha384-' + stsCrypto.digest('sha384', bytes, 'base64');
      bufferHashes.set(bytes, made);
      return made;
    }
    const text = String(bytes);
    const known = textHashes.get(text);
    if (known) {
      return known;
    }
    const value = 'sha384-' + stsCrypto.digest('sha384', text, 'base64');
    textHashes.set(text, value);
    return value;
  }

  /**
   * Returns the integrity value of the bytes a registered path serves, or ''
   * where nothing is registered for it (logged once, STS-CORE-0185).
   *
   * @param scriptPath - the root-relative path
   * @returns the integrity value, or ''
   */
  static forPath(scriptPath: string): string {
    log.debug("Entering ScriptIntegrity.forPath(). " + scriptPath);
    const key = String(scriptPath).split('?')[0];
    const loader = loaders.get(key);
    let bytes: Bytes | null = null;
    try {
      bytes = loader ? loader() : null;
    } catch (e) {
      log.debug("Caught in ScriptIntegrity.forPath(): " +
                ((e && (e as Error).message) || e));
      // A loader that throws serves nothing either: reported below.
      bytes = null;
    }
    if (bytes === null || bytes === undefined) {
      if (!reported.has(key)) {
        reported.add(key);
        log.error(errorCodes.tag('STS-CORE-0185') + 'script integrity: ' +
                  'no bytes are registered for ' + key + ', so its tag ' +
                  'carries a nonce and no integrity value.');
      }
      log.debug("Leaving ScriptIntegrity.forPath(). None.");
      return '';
    }
    const out = ScriptIntegrity.of(bytes);
    log.debug("Leaving ScriptIntegrity.forPath().");
    return out;
  }

  /**
   * Starts the scripts of one response, with a fresh nonce: 128 random bits,
   * base64url.
   *
   * @returns the response's script set
   */
  static scripts(): ScriptSet {
    log.debug("Entering ScriptIntegrity.scripts().");
    const out = new ScriptSet(stsCrypto.randomToken(NONCE_BITS));
    log.debug("Leaving ScriptIntegrity.scripts().");
    return out;
  }

  /**
   * Returns the `script-src` for a document a `ScriptSet` was bound to, or
   * `'none'` for one no drawing bound: the policy then admits nothing,
   * rather than anything read off the document.
   *
   * @param html - the document, exactly as it was bound
   * @returns the directive's value
   */
  static boundTo(html: string): string {
    log.debug("Entering ScriptIntegrity.boundTo().");
    const set = bound.get(String(html));
    const out = set ? set.sources() : "'none'";
    log.debug("Leaving ScriptIntegrity.boundTo(). " +
              (set ? 'Bound.' : 'Not bound.'));
    return out;
  }

  /**
   * Forgets every registration and cached hash, for a test.
   */
  static reset(): void {
    log.debug("Entering ScriptIntegrity.reset().");
    loaders.clear();
    textHashes.clear();
    reported.clear();
    bound.clear();
    log.debug("Leaving ScriptIntegrity.reset().");
  }
}

export = ScriptIntegrity;
