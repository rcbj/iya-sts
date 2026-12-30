// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: public_suffix.ts
//
// ---------------------------------------------------------------------------
// THE DOMAIN SOMEBODY REGISTERED, UNDER THE PUBLIC SUFFIX LIST (#3513).
//
// The list is data that changes and is not this service's, so none is
// shipped: it is fetched from the address in `oauth2.publicSuffixListUrl` the
// first time a question needs it, again after a day, and not used once it is
// thirty days old. With no list there is no answer, and never a guess: the
// last two labels of a name are somebody's whole registry as often as not.
//
// Both of its divisions count, and a name only the implicit `*` rule matches
// has no answer either.
// ---------------------------------------------------------------------------

import nodeUrl = require('url');
import helpers = require('./helpers');
import config = require('./config');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');

type Json = any;

interface List {
  rules: Set<string>;
  fetchedAt: number;
  from: string;
}

const { log } = helpers;

let held: List | null = null;
let triedAt = 0;
let under: Promise<void> | null = null;

/** Finds registrable domains. */
class PublicSuffix {
  /**
   * The rules of a list, each in A-labels, or null for a text that is none.
   *
   * @param text - the list
   * @returns the rules
   */
  static rules(text: string): Set<string> | null {
    log.debug("Entering PublicSuffix.rules().");
    const out = new Set<string>();
    text.split(/\r?\n/).forEach(function (line): void {
      const rule = line.trim().split(/\s/)[0];
      const mark = (/^(!|\*\.)?/.exec(rule) as Json)[0];
      const name = rule && !rule.startsWith('//')
        ? nodeUrl.domainToASCII(rule.slice(mark.length)) : '';
      if (name) {
        out.add(mark + name);
      }
    });
    log.debug("Leaving PublicSuffix.rules(). " + out.size);
    // A page that is not the list has no such line.
    return out.has('com') && out.has('org') ? out : null;
  }

  /**
   * The registrable domain of a name under some rules.
   *
   * @param rules - the rules
   * @param domain - the name, in lower-case A-labels
   * @returns the domain, or '' for a public suffix and for an unknown one
   */
  static under(rules: Set<string>, domain: string): string {
    log.debug("Entering PublicSuffix.under().");
    const labels = domain.split('.');
    // How many labels the suffix has: an exception's rule less one, and
    // otherwise the longest.
    let size = 0;
    let excepted = false;
    labels.forEach(function (_label, at): void {
      const tail = labels.slice(at).join('.');
      const rest = labels.slice(at + 1).join('.');
      const count = labels.length - at;
      if (!excepted && rules.has('!' + tail)) {
        excepted = true;
        size = count - 1;
      } else if (!excepted && (rules.has(tail) ||
          (rest && rules.has('*.' + rest)))) {
        size = Math.max(size, count);
      }
    });
    log.debug("Leaving PublicSuffix.under(). " + size);
    return size > 0 && labels.length > size
      ? labels.slice(-size - 1).join('.') : '';
  }

  private static async fetched(url: string): Promise<void> {
    log.debug("Entering PublicSuffix.fetched().");
    const got: Json = await require('../federation/federation_http')
      .fetchPublished(url, { accept: 'text/plain',
        maxBytes: CommonProperties.PUBLIC_SUFFIX_BYTES });
    const rules = got.ok && got.status === HttpStatus.OK
      ? PublicSuffix.rules(got.body.toString('utf8')) : null;
    if (rules) {
      held = { rules: rules, fetchedAt: Date.now(), from: url };
    } else {
      log.warn('public suffix list: ' + url + ' was not read' +
        (got.why ? ': ' + got.why : ', or is not the list') + '.');
    }
    log.debug("Leaving PublicSuffix.fetched(). " + !!rules);
  }

  /**
   * The registrable domain of a name, by the list that is current.
   *
   * @param domain - the name, in lower-case A-labels
   * @returns a promise of the domain, of '' for a name that has none, or of
   *   null where there is no list to ask
   */
  static async registrable(domain: string): Promise<string | null> {
    log.debug("Entering PublicSuffix.registrable().");
    const url = String(config.value('oauth2.publicSuffixListUrl') || '');
    const old = function (after: number): boolean {
      return !held || held.from !== url ||
        Date.now() - held.fetchedAt > after;
    };
    if (url && old(CommonProperties.PUBLIC_SUFFIX_FRESH_MS) && (under ||
        Date.now() - triedAt > CommonProperties.PUBLIC_SUFFIX_RETRY_MS)) {
      if (!under) {
        triedAt = Date.now();
        under = PublicSuffix.fetched(url).finally(function (): void {
          under = null;
        });
      }
      await under;
    }
    const usable = !old(CommonProperties.PUBLIC_SUFFIX_OLDEST_MS);
    log.debug("Leaving PublicSuffix.registrable(). " + usable);
    return usable ? PublicSuffix.under((held as List).rules, domain) : null;
  }

  /** Forgets the list, for a test. */
  static forget(): void {
    log.debug("Entering PublicSuffix.forget().");
    held = null;
    triedAt = 0;
    log.debug("Leaving PublicSuffix.forget().");
  }
}

export = PublicSuffix;
