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
// and the policy's `script-src` is the nonce and the hashes, read back off the
// document itself (`sources()`), so a page and its policy cannot name
// different scripts. Neither `'self'` nor `'strict-dynamic'` is in it.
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
const TAG = /<script\b[^>]*>/gi;
const ATTRIBUTE = function (name: string): RegExp {
  return new RegExp('\\s' + name + '="([^"]*)"', 'i');
};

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
   * Returns a fresh nonce for one response: 128 random bits, base64url.
   *
   * @returns the nonce
   */
  static nonce(): string {
    log.debug("Entering ScriptIntegrity.nonce().");
    const out = stsCrypto.randomToken(NONCE_BITS);
    log.debug("Leaving ScriptIntegrity.nonce().");
    return out;
  }

  /**
   * Draws a script tag carrying its integrity value and the response's
   * nonce: `<script src="…"[ defer] integrity="…" nonce="…"></script>`.
   *
   * @param src - the root-relative path, already escaped where it must be
   * @param integrity - `of()`'s or `forPath()`'s answer; '' draws none
   * @param nonce - the response's nonce
   * @param defer - whether the tag is deferred
   * @returns the tag
   */
  static tag(src: string, integrity: string, nonce: string,
             defer?: boolean): string {
    log.debug("Entering ScriptIntegrity.tag(). " + src);
    const out = '<script src="' + src + '"' + (defer ? ' defer' : '') +
      (integrity ? ' integrity="' + integrity + '"' : '') +
      ' nonce="' + nonce + '"></script>';
    log.debug("Leaving ScriptIntegrity.tag().");
    return out;
  }

  /**
   * Returns the `script-src` value a document's script tags need: the
   * nonce they carry and each integrity value, in document order, each once;
   * `'none'` for a document with no script.
   *
   * @param html - the document, as it will be sent
   * @returns the directive's value
   */
  static sources(html: string): string {
    log.debug("Entering ScriptIntegrity.sources().");
    const nonces: string[] = [];
    const hashes: string[] = [];
    (String(html || '').match(TAG) || []).forEach(function (tag: string) {
      const nonce = ATTRIBUTE('nonce').exec(tag);
      const integrity = ATTRIBUTE('integrity').exec(tag);
      if (nonce && nonce[1] && nonces.indexOf(nonce[1]) < 0) {
        nonces.push(nonce[1]);
      }
      if (integrity && integrity[1]) {
        integrity[1].split(/\s+/).filter(Boolean).forEach(function (one) {
          if (hashes.indexOf(one) < 0) {
            hashes.push(one);
          }
        });
      }
    });
    const out = nonces.map(function (one) {
      return "'nonce-" + one + "'";
    }).concat(hashes.map(function (one) {
      return "'" + one + "'";
    })).join(' ');
    log.debug("Leaving ScriptIntegrity.sources(). " + nonces.length +
              " nonce(s), " + hashes.length + " hash(es).");
    return out || "'none'";
  }

  /**
   * Forgets every registration and cached hash, for a test.
   */
  static reset(): void {
    log.debug("Entering ScriptIntegrity.reset().");
    loaders.clear();
    textHashes.clear();
    reported.clear();
    log.debug("Leaving ScriptIntegrity.reset().");
  }
}

export = ScriptIntegrity;
