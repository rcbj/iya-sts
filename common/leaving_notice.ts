// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: leaving_notice.ts
//
// ---------------------------------------------------------------------------
// WHAT A STATIC SURFACE NEEDS TO KNOW TO ASK BEFORE A LINK LEAVES THIS
// SERVICE (ASVS 5.0.0 3.7.3, 2026-11-30).
//
// The notice itself is the browser's (`common/web_leaving.ts`). The page
// knows its own origin; what it cannot know is which OTHER origins are this
// service's, and which hosts the realm has said it trusts. This draws both
// onto the shell's `<html>` (`common/shell_document.ts`):
//
//   * `data-sts-own-origins` — this service's other listeners
//     (`listener_map.js`'s `ownOrigins()`, where custom listeners are
//     defined), `global.publicBaseUrl` and `debugger.publicBaseUrl`. A link
//     to any of them stays inside this service and is not asked about.
//   * `data-sts-trusted-hosts` — THE OUTBOUND GATE'S LIST,
//     `security.outboundAllowedHosts`: the hosts every outbound request a
//     partner, client or caller can influence is held to
//     (`federation/federation_http.ts`'s `vetHost()`, and
//     `common/revocation_status.js`'s `hostRefusal()` for the addresses a
//     certificate names). rcbj's direction on this ticket was to use that
//     gate's notion of a trusted destination rather than invent a second
//     allowlist, so there is no second list: the realm either lets the
//     hosts it already trusts skip the notice, or it does not. An entry
//     `*` names every host, and that is the list's default, so turning the
//     switch on without narrowing the list trusts every outside site. It
//     is drawn only while `security.leavingNoticeTrustsOutboundHosts` is
//     on in the ambient realm, which is off by default — so by default
//     every outside
//     site asks, which is what 3.7.3 requires — and drawing it publishes
//     the list to anybody who loads a page, which the setting's
//     description says.
//   * `data-sts-leaving-remember` — `on` while the realm's
//     `security.leavingNoticeRemember` is (the default in both modes,
//     #2982): the dialog then offers a box that keeps a Continue's origin
//     for the signed-in subject in the tab's sessionStorage
//     (`common/web_leaving.ts` argues where and for how long). Off, it is
//     not drawn, so the browser neither offers the box nor reads what an
//     earlier page kept.
//
// EACH ATTRIBUTE IS DRAWN ONLY WHERE IT HAS A VALUE, so a service with no
// custom listener, no pinned base, the trust switch off and remembering
// off draws the shell it drew before #2982, byte for byte; with
// remembering at its default the one attribute more is
// `data-sts-leaving-remember="on"`.
//
// A LIBRARY (rule 3) and a static utility class: `helpers`, `config`, and
// `listener_map` reached lazily (it requires `helpers` and `config`, and
// `shell_document.ts` is loaded by modules that load before it is
// installed). It registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');

const { log } = helpers;

/**
 * The shell's facts for the leaving notice.
 */
class LeavingNotice {
  static readonly OWN_ATTRIBUTE = 'data-sts-own-origins';
  static readonly TRUSTED_ATTRIBUTE = 'data-sts-trusted-hosts';
  static readonly SWITCH = 'security.leavingNoticeTrustsOutboundHosts';
  static readonly GATE_LIST = 'security.outboundAllowedHosts';
  static readonly REMEMBER_ATTRIBUTE = 'data-sts-leaving-remember';
  static readonly REMEMBER_SETTING = 'security.leavingNoticeRemember';

  // THE LIST'S ADDRESS ENTRIES ARE LEFT OUT (#2587): a group word
  // (`private`, `loopback`, ...) and a CIDR say which internal addresses
  // this service may DIAL, and name no host a person's link could go to.
  // Kept, the word `private` would trust a site whose host is literally
  // `private`. The group words are the outbound module's, required lazily:
  // it requires `helpers`, which modules loaded before this one reach.
  /**
   * The host entries of the outbound gate's list, as `vetHost()` reads them:
   * comma separated, trimmed, lower case, without its group words and CIDRs.
   *
   * @returns the entries
   */
  static outboundAllowedHosts(): string[] {
    log.debug("Entering LeavingNotice.outboundAllowedHosts().");
    const groups: string[] = require('../federation/federation_http')
      .ADDRESS_GROUPS;
    const out = ([] as string[]).concat(
      config.value(LeavingNotice.GATE_LIST) || [])
      .join(',').split(',').map(function (one: string): string {
        return one.trim().toLowerCase();
      }).filter(function (one: string): boolean {
        return !!one && one.indexOf('/') < 0 && groups.indexOf(one) < 0;
      });
    log.debug("Leaving LeavingNotice.outboundAllowedHosts(). " + out.length);
    return out;
  }

  /**
   * The hosts a link may go to without the notice in the ambient realm:
   * the outbound gate's list while the switch is on, else none.
   *
   * @returns the entries
   */
  static trustedHosts(): string[] {
    log.debug("Entering LeavingNotice.trustedHosts().");
    if (!config.value(LeavingNotice.SWITCH)) {
      log.debug("Leaving LeavingNotice.trustedHosts(). Switch off.");
      return [];
    }
    const out = LeavingNotice.outboundAllowedHosts();
    log.debug("Leaving LeavingNotice.trustedHosts(). " + out.length);
    return out;
  }

  /**
   * An origin, lower case, or '' for what is not an absolute URL.
   *
   * @param text - a URL
   * @returns the origin
   */
  static originOf(text: unknown): string {
    log.debug("Entering LeavingNotice.originOf().");
    let out = '';
    const raw = String(text || '').trim();
    if (raw) {
      try {
        const origin = new URL(raw).origin;
        out = origin === 'null' ? '' : origin.toLowerCase();
      } catch (e) {
        // A setting that is not a URL names no origin.
        log.debug("Caught in LeavingNotice.originOf(): " +
                  ((e && e.message) || e));
        out = '';
      }
    }
    log.debug("Leaving LeavingNotice.originOf().");
    return out;
  }

  /**
   * This service's own origins beyond the page's: its other listeners and
   * its configured public bases.
   *
   * @returns the origins, each once
   */
  static ownOrigins(): string[] {
    log.debug("Entering LeavingNotice.ownOrigins().");
    const out: string[] = [];
    const add = function (origin: string): void {
      if (origin && out.indexOf(origin) < 0) {
        out.push(origin);
      }
    };
    try {
      const listenerMap = require('./listener_map');
      if (!listenerMap.isTrivial()) {
        listenerMap.ownOrigins().forEach(function (one: string): void {
          add(LeavingNotice.originOf(one));
        });
      }
    } catch (e) {
      // No listener map here (a library tested on its own): the page's own
      // origin and the configured bases are all there is.
      log.debug("Caught in LeavingNotice.ownOrigins(): " +
                ((e && e.message) || e));
    }
    add(LeavingNotice.originOf(config.value('global.publicBaseUrl')));
    add(LeavingNotice.originOf(config.value('debugger.publicBaseUrl')));
    log.debug("Leaving LeavingNotice.ownOrigins(). " + out.length);
    return out;
  }

  /**
   * The shell's `data-sts-*` attributes for the notice; one with nothing
   * to say is drawn empty, which the shell leaves out.
   *
   * @returns the attributes, in order
   */
  static shellAttributes(): Array<[string, string]> {
    log.debug("Entering LeavingNotice.shellAttributes().");
    const out: Array<[string, string]> = [
      [LeavingNotice.OWN_ATTRIBUTE, LeavingNotice.ownOrigins().join(' ')],
      [LeavingNotice.TRUSTED_ATTRIBUTE, LeavingNotice.trustedHosts().join(',')],
      [LeavingNotice.REMEMBER_ATTRIBUTE,
       config.value(LeavingNotice.REMEMBER_SETTING) === true ? 'on' : '']
    ];
    log.debug("Leaving LeavingNotice.shellAttributes().");
    return out;
  }
}

export = LeavingNotice;
