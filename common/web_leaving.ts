// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_leaving.ts
//
// ---------------------------------------------------------------------------
// THE LEAVING NOTICE (ASVS 5.0.0 3.7.3, 2026-11-30).
//
// "The application only navigates to URLs outside its control after showing
// a notification that the user is being taken away, with an option to
// cancel." An independent review found every such link on the static
// surfaces navigating at once: an application's home page on the portal,
// the front page's links to the repository and documentation, a person's
// published DID document, the web wallet, the footer on every page.
//
// ONE STEP, IN THE BROWSER, FOR EVERY LINK A SURFACE DRAWS. `install()`
// puts one click listener on the document, in the capture phase, so it
// runs before the surface's own router; a press on a link whose
// destination leaves this service is held (`preventDefault()`) and a
// `<dialog>` says where it goes — the whole address, as text — with
// Continue and Cancel, Cancel focused. Continue goes there in the way the
// link would have (a new tab, without an opener, for `target="_blank"` or a
// modified or middle click; the named window a named target names);
// Cancel, Escape or a click outside goes
// nowhere. A delegated listener rather than a rewritten `href` because
// every renderer draws its own links, and a rule each of forty renderers
// had to remember is one somebody forgets; and no server route, because a
// route that took a destination and answered a page pointing at it would
// be one parameter away from an open redirector.
//
// WHICH DESTINATION LEAVES (`decide()`): an http or https address whose
// origin is not the page's own, not one of this service's other listeners
// (`data-sts-own-origins`, drawn by `common/leaving_notice.ts`), and whose
// host is not one the realm's configuration explicitly trusts
// (`data-sts-trusted-hosts`). The second list is the OUTBOUND GATE's:
// `security.outboundAllowedHosts`, the hosts this service may dial, which
// `federation/federation_http.ts`'s `vetHost()` and
// `common/revocation_status.js`'s `hostAllowed()` hold every influenced
// outbound request to, in the same grammar (an exact name, a leading dot
// for a whole domain, or `*` for every host; an empty list names none).
// It reaches the page only while the realm turns
// `security.leavingNoticeTrustsOutboundHosts` on, which is off by default,
// so by default every outside site asks. Another scheme — a wallet's
// `openid-credential-offer://`, `mailto:`, a `data:` download — is not a
// site this service could be taken to, and is left to the browser and the
// operating system, which ask about it themselves.
//
// THE SIGN-IN SURFACES ASK ONLY ABOUT THE LINKS THEY MARK (ASVS 5.0.0
// 3.7.3's second pass, 2026-11-30). The sign-in screen, its steps and the
// consent screen draw two kinds of outside link that are the page's own and
// no protocol's: a dynamically registered client's `policy_uri` and
// `tos_uri` (`authn/web_client_display.ts`) and the realm logo's
// `branding.logoLinkUrl` (`common/web_surface.ts`'s `brandHeader()`). Each
// carries `data-sts-leaving="ask"`, and `installMarked()` — which
// `WebSurface.start()` installs on every surface that does not ask for the
// whole notice — holds a press on such a link and on nothing else, so a
// wallet's or a partner's hand-off on the same page is untouched. A marked
// press asks for EVERY outside site: the trusted-host list is never read
// there, because those shells never draw it (`common/leaving_notice.ts`),
// so installing the notice there publishes nothing to an anonymous visitor.
// Where the whole notice is installed as well, it answers the marked links
// too, and the marked listener stands aside.
//
// WHAT IT DOES NOT COVER, SAID HERE SO NOBODY ASSUMES IT: a navigation a
// protocol specification requires is not a link on these surfaces, so this
// listener does not see it. `common/redirect_notice.ts` asks about that
// hop, and only while `security.protocolLeavingNotice` holds a browser's
// document navigation. A link on a server-drawn page with no script (an
// error page's footer) is not asked about here. The browser's own "Open
// link in new tab" from the context menu cannot be intercepted, and the
// address is shown before it is chosen.
//
// A CONTINUE CAN BE REMEMBERED (#2982, rcbj 2026-12-19: "Remember this
// decision for each user / session"). Where the shell carries
// `data-sts-leaving-remember="on"` (`security.leavingNoticeRemember`, on by
// default, drawn by `common/leaving_notice.ts`), the dialog has a box, not
// ticked, "Don't ask again for <origin> during this session". Continue with
// it ticked keeps the destination's ORIGIN — scheme, host and port, never a
// path, never a wildcard — and a later press on a link to that origin goes
// there as the link would have, with no dialog. Cancel, Escape and a press
// outside keep nothing: a remembered Cancel would make a link silently
// dead.
//
//   * WHERE: the tab's `sessionStorage`, one entry per realm
//     (`sts-leaving-remembered` and the realm's path prefix), holding the
//     subject it belongs to and at most `REMEMBER_CAP` origins, the oldest
//     dropped. Nothing else — no token, no session id, no path.
//   * WHOSE: the subject the runtime signed in as (the console's, the
//     portal's and the reports application's ID Token `sub`, handed to
//     `install()`); a page that knows nobody (the front page) keeps its own,
//     anonymous entry. An entry written for one subject is not read for
//     another — so a second person in the same tab is asked again — and is
//     replaced by the next one kept.
//   * FOR HOW LONG: the tab's session, and the sign-on session — the
//     sign-out surface forgets every entry once a sign-out succeeds
//     (`forget()`, `logout/web_signout.ts`), and a tab that is closed loses
//     its sessionStorage.
//   * THE EXCEPTIONS STAY: only a destination `decide()` says leaves is
//     ever looked up, and a shell drawn with the setting off draws no
//     attribute, so nothing kept is read and every outside link asks again.
//     The server-drawn protocol notice keeps its own list on the sign-on
//     session (`common/redirect_notice.ts`); a page with a script cannot
//     write that one, and this one is never sent to the server.
//
// A `web_` MODULE (`common/CLAUDE.md` 3cl): it requires nothing, logs
// nothing, and reaches the browser only through the objects it is handed.
// ---------------------------------------------------------------------------

type Json = any;

/**
 * Whether a press on a link leaves this service, and where it goes.
 */
interface LeavingDecision {
  leaves: boolean;
  url: string;
  host: string;
}

// The English of each message, where a translator does not have it.
const ENGLISH: Record<string, string> = {
  'leaving.title': 'You are leaving this service',
  'leaving.text': 'This link goes to a site this service does not ' +
    'control. Check the address before you go on.',
  'leaving.address': 'Address',
  'leaving.newTab': 'It opens in a new tab.',
  'leaving.continue': 'Continue',
  'leaving.cancel': 'Cancel',
  'leaving.remember': 'Don\'t ask again for {origin} during this session'
};

// The catalog namespace the words are in: `browser`, which every surface's
// translator loads (`common/web_i18n.ts`).
const NAMESPACE = 'browser';

/**
 * The leaving notice: which links leave this service, and the dialog that
 * asks before they do.
 */
class WebLeaving {
  static readonly OWN_ATTRIBUTE = 'data-sts-own-origins';
  static readonly TRUSTED_ATTRIBUTE = 'data-sts-trusted-hosts';
  static readonly DIALOG_ID = 'sts-leaving';
  // The attribute a page's own outside link carries where only marked
  // links ask (`installMarked()`), and its value.
  static readonly MARK_ATTRIBUTE = 'data-sts-leaving';
  static readonly MARK_VALUE = 'ask';
  // The shell's switch for remembering a Continue, and its value when on.
  static readonly REMEMBER_ATTRIBUTE = 'data-sts-leaving-remember';
  static readonly REMEMBER_ON = 'on';
  // The sessionStorage entry's name; the realm's path prefix follows it.
  static readonly STORE_KEY = 'sts-leaving-remembered';
  // How many origins one entry keeps; the oldest goes past it. The server's
  // own list has the same bound (`CommonProperties.LEAVING_REMEMBER_CAP`).
  static readonly REMEMBER_CAP = 32;

  /**
   * A list as a shell attribute carries it: comma or space separated,
   * trimmed, lower case, empties dropped.
   *
   * @param text - the attribute's value
   * @returns the entries
   */
  static parseList(text: unknown): string[] {
    return String(text === null || text === undefined ? '' : text)
      .split(/[\s,]+/).map(function (one: string): string {
        return one.trim().toLowerCase();
      }).filter(Boolean);
  }

  /**
   * Whether a host is on a list in the outbound gate's grammar: an exact
   * name, a leading dot for every name under a domain, or `*` for every
   * host. An empty list names none.
   *
   * @param host - the host name
   * @param list - the entries, lower case
   * @returns true when listed
   */
  static hostListed(host: unknown, list: string[]): boolean {
    const named = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
    if (!named) {
      return false;
    }
    return (list || []).some(function (one: string): boolean {
      if (one === '*') {
        return true;
      }
      return one.charAt(0) === '.' ? named.endsWith(one) : named === one;
    });
  }

  /**
   * Decides whether a link's destination leaves this service.
   *
   * @param href - the link's `href`, as written
   * @param here - the page's own address
   * @param own - this service's other origins
   * @param trusted - the hosts the realm trusts, or none
   * @returns the decision
   */
  static decide(href: unknown, here: string, own: string[],
                trusted: string[]): LeavingDecision {
    let url: URL;
    let page: URL;
    try {
      page = new URL(String(here));
      url = new URL(String(href === null || href === undefined ? '' : href),
                    page.href);
    } catch {
      // Not an address a browser would follow: nothing to ask about.
      return { leaves: false, url: '', host: '' };
    }
    const stays = { leaves: false, url: url.href, host: url.hostname };
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return stays;
    }
    if (url.origin === page.origin) {
      return stays;
    }
    if ((own || []).indexOf(url.origin.toLowerCase()) >= 0) {
      return stays;
    }
    if (WebLeaving.hostListed(url.hostname, trusted || [])) {
      return stays;
    }
    return { leaves: true, url: url.href, host: url.hostname };
  }

  /**
   * The two lists the shell drew on `<html>`.
   *
   * @param doc - the document
   * @returns `{ own, trusted }`
   */
  static facts(doc: Json): { own: string[], trusted: string[] } {
    const root = doc && doc.documentElement;
    const read = function (name: string): string {
      return root && typeof root.getAttribute === 'function'
        ? String(root.getAttribute(name) || '') : '';
    };
    return {
      own: WebLeaving.parseList(read(WebLeaving.OWN_ATTRIBUTE)),
      trusted: WebLeaving.parseList(read(WebLeaving.TRUSTED_ATTRIBUTE))
    };
  }

  /**
   * A message in the page's language, or its English.
   *
   * @param t - the page's translator, or nothing
   * @param key - the key, without the namespace
   * @returns the text
   */
  static said(t: Json, key: string, params?: Record<string, string>):
    string {
    const full = NAMESPACE + '.' + key;
    if (t && typeof t.has === 'function' && typeof t.text === 'function' &&
        t.has(full)) {
      return String(t.text(full, params || {}));
    }
    let text = ENGLISH[key] || key;
    Object.keys(params || {}).forEach(function (name: string): void {
      text = text.split('{' + name + '}').join(String((params || {})[name]));
    });
    return text;
  }

  /**
   * Whether the shell lets a Continue be remembered.
   *
   * @param doc - the document
   * @returns true where the shell drew the switch on
   */
  static rememberOn(doc: Json): boolean {
    const root = doc && doc.documentElement;
    return !!root && typeof root.getAttribute === 'function' &&
      String(root.getAttribute(WebLeaving.REMEMBER_ATTRIBUTE) || '') ===
        WebLeaving.REMEMBER_ON;
  }

  /**
   * An address's origin as it is remembered: an http(s) origin, lower
   * case, or '' for anything else.
   *
   * @param url - the address
   * @returns the origin, or ''
   */
  static originOf(url: unknown): string {
    try {
      const parsed = new URL(String(url));
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return '';
      }
      return parsed.origin.toLowerCase();
    } catch {
      // Not an absolute address: nothing to remember it by.
      return '';
    }
  }

  /**
   * The sessionStorage entry's name for the page's realm: the realm's path
   * prefix (`/realm/<name>`) after the fixed name, nothing for the default
   * realm.
   *
   * @param env - the browser's objects
   * @returns the name
   */
  static storeKey(env: Json): string {
    const path = String((env && env.location && env.location.pathname) ||
                        '');
    const realm = /^\/realm\/[^/]+/.exec(path);
    return WebLeaving.STORE_KEY + (realm ? realm[0] : '');
  }

  /**
   * The subject the page's runtime signed in as, or '' for nobody.
   *
   * @param env - the browser's objects
   * @returns the subject
   */
  static subjectOf(env: Json): string {
    const doc = env && env.document;
    const read = doc && doc.stsLeavingSubject;
    if (typeof read !== 'function') {
      return '';
    }
    try {
      return String(read() || '');
    } catch {
      // A runtime that cannot say: nobody, the anonymous entry.
      return '';
    }
  }

  /**
   * The origins kept for this realm and this subject, while the shell
   * lets a Continue be remembered; none where storage is refused.
   *
   * @param env - the browser's objects
   * @returns the origins, the newest last
   */
  static rememberedOrigins(env: Json): string[] {
    const store = env && env.sessionStorage;
    if (!store || !WebLeaving.rememberOn(env.document)) {
      return [];
    }
    try {
      const kept = JSON.parse(store.getItem(WebLeaving.storeKey(env)) ||
                              'null');
      if (!kept || typeof kept !== 'object' ||
          String(kept.s) !== WebLeaving.subjectOf(env) ||
          !Array.isArray(kept.o)) {
        return [];
      }
      return kept.o.filter(function (one: unknown): boolean {
        return typeof one === 'string' && WebLeaving.originOf(one) === one;
      }).slice(-WebLeaving.REMEMBER_CAP);
    } catch {
      // Storage refused or the entry is not JSON: nothing kept, so the
      // notice asks, which is never the wrong answer.
      return [];
    }
  }

  /**
   * Whether a destination's origin is kept for this realm and subject.
   *
   * @param env - the browser's objects
   * @param url - the destination
   * @returns true when the notice is not shown for it
   */
  static remembered(env: Json, url: string): boolean {
    const origin = WebLeaving.originOf(url);
    return !!origin &&
      WebLeaving.rememberedOrigins(env).indexOf(origin) >= 0;
  }

  /**
   * Keeps a destination's origin for this realm and subject: the newest
   * last, the oldest dropped past the cap. An entry another subject wrote
   * is replaced.
   *
   * @param env - the browser's objects
   * @param url - the destination
   * @returns true when it was kept
   */
  static remember(env: Json, url: string): boolean {
    const origin = WebLeaving.originOf(url);
    const store = env && env.sessionStorage;
    if (!origin || !store || !WebLeaving.rememberOn(env.document)) {
      return false;
    }
    const list = WebLeaving.rememberedOrigins(env).filter(
      function (one: string): boolean {
        return one !== origin;
      });
    list.push(origin);
    try {
      store.setItem(WebLeaving.storeKey(env), JSON.stringify({
        s: WebLeaving.subjectOf(env),
        o: list.slice(-WebLeaving.REMEMBER_CAP) }));
      return true;
    } catch {
      // STORAGE REFUSED (full, or a private window that keeps none): the
      // notice asks next time, as it would have.
      return false;
    }
  }

  /**
   * Forgets every origin kept in this tab, for every realm and subject:
   * what a sign-out does.
   *
   * @param env - the browser's objects
   * @returns nothing
   */
  static forget(env: Json): void {
    const store = env && env.sessionStorage;
    if (!store) {
      return;
    }
    try {
      const names: string[] = [];
      for (let i = 0; i < Number(store.length || 0); i++) {
        const name = String(store.key(i) || '');
        if (name.indexOf(WebLeaving.STORE_KEY) === 0) {
          names.push(name);
        }
      }
      names.forEach(function (name: string): void {
        store.removeItem(name);
      });
    } catch {
      // Storage refused: there was nothing it could have kept either.
      return;
    }
  }

  /**
   * Where a press would have opened its link: '' for this tab, or the
   * window name for another — the link's own target (`_blank` or a named
   * window; `_self`, `_top` and `_parent` are this tab, since no surface
   * is framed), or `_blank` for a modifier or the middle button.
   *
   * @param event - the click
   * @param link - the link
   * @returns the window name, or '' for this tab
   */
  static targetOf(event: Json, link: Json): string {
    const target = String((link && link.getAttribute &&
      link.getAttribute('target')) || '').trim();
    if (event && (event.ctrlKey || event.metaKey || event.shiftKey ||
        event.button === 1)) {
      return '_blank';
    }
    if (!target || ['_self', '_top', '_parent']
      .indexOf(target.toLowerCase()) >= 0) {
      return '';
    }
    return target.toLowerCase() === '_blank' ? '_blank' : target;
  }

  /**
   * Whether a press would have opened a new tab or window.
   *
   * @param event - the click
   * @param link - the link
   * @returns true for another tab or window
   */
  static wantsNewTab(event: Json, link: Json): boolean {
    return WebLeaving.targetOf(event, link) !== '';
  }

  /**
   * A link's destination as written: `href`, or SVG's `xlink:href`.
   *
   * @param link - an `<a>` or `<area>`, HTML or SVG
   * @returns the address, or '' for a link with none
   */
  static hrefOf(link: Json): string {
    if (!link || typeof link.getAttribute !== 'function') {
      return '';
    }
    let href = link.getAttribute('href');
    if ((href === null || href === undefined) &&
        typeof link.getAttributeNS === 'function') {
      href = link.getAttributeNS('http://www.w3.org/1999/xlink', 'href');
    }
    if (href === null || href === undefined) {
      href = link.getAttribute('xlink:href');
    }
    return href === null || href === undefined ? '' : String(href);
  }

  /**
   * Goes where the link went, in the way it would have.
   *
   * @param env - the browser's objects
   * @param url - the destination
   * @param target - the window name, or '' for this tab
   */
  static go(env: Json, url: string, target: string): void {
    if (target && env.window && typeof env.window.open === 'function') {
      env.window.open(url, target, 'noopener,noreferrer');
      return;
    }
    env.location.assign(url);
  }

  /**
   * Shows the notice for one destination.
   *
   * @param env - the browser's objects: `document`, `window`, `location`
   * @param t - the page's translator, or nothing
   * @param url - the destination
   * @param target - the window it would open in, or '' for this tab
   */
  static show(env: Json, t: Json, url: string, target: string): void {
    // KEPT BY AN EARLIER CONTINUE (#2982): no dialog, straight there.
    if (WebLeaving.remembered(env, url)) {
      WebLeaving.go(env, url, target);
      return;
    }
    const newTab = target !== '';
    const doc = env.document;
    const old = doc.getElementById(WebLeaving.DIALOG_ID);
    if (old) {
      old.remove();
    }
    const dialog = doc.createElement('dialog');
    if (typeof dialog.showModal !== 'function') {
      // No <dialog> here: the browser's own confirmation, the same choice.
      const ok = env.window && typeof env.window.confirm === 'function' &&
        env.window.confirm(WebLeaving.said(t, 'leaving.title') + '\n\n' +
                           WebLeaving.said(t, 'leaving.text') + '\n\n' + url);
      if (ok) {
        WebLeaving.go(env, url, target);
      }
      return;
    }
    dialog.id = WebLeaving.DIALOG_ID;
    dialog.className = 'sts-leaving';
    dialog.setAttribute('aria-labelledby', WebLeaving.DIALOG_ID + '-title');
    const add = function (parent: Json, tag: string, text: string): Json {
      const node = doc.createElement(tag);
      node.textContent = text;
      parent.appendChild(node);
      return node;
    };
    const title = add(dialog, 'h2', WebLeaving.said(t, 'leaving.title'));
    title.id = WebLeaving.DIALOG_ID + '-title';
    add(dialog, 'p', WebLeaving.said(t, 'leaving.text'));
    const where = add(dialog, 'p', WebLeaving.said(t, 'leaving.address') +
                      ': ');
    const code = add(where, 'code', url);
    code.id = WebLeaving.DIALOG_ID + '-url';
    if (newTab) {
      add(dialog, 'p', WebLeaving.said(t, 'leaving.newTab'));
    }
    // THE BOX (#2982): not ticked, and only where the shell lets a Continue
    // be remembered and there is an origin to remember it by.
    const origin = WebLeaving.originOf(url);
    let box: Json = null;
    if (origin && env.sessionStorage && WebLeaving.rememberOn(doc)) {
      const row = doc.createElement('p');
      const label = doc.createElement('label');
      box = doc.createElement('input');
      box.type = 'checkbox';
      box.id = WebLeaving.DIALOG_ID + '-remember';
      box.checked = false;
      label.appendChild(box);
      label.appendChild(doc.createTextNode(' ' + WebLeaving.said(t,
        'leaving.remember', { origin: origin })));
      row.appendChild(label);
      dialog.appendChild(row);
    }
    const buttons = doc.createElement('p');
    dialog.appendChild(buttons);
    const go = add(buttons, 'button', WebLeaving.said(t, 'leaving.continue'));
    go.type = 'button';
    go.id = WebLeaving.DIALOG_ID + '-continue';
    buttons.appendChild(doc.createTextNode(' '));
    const cancel = add(buttons, 'button',
                       WebLeaving.said(t, 'leaving.cancel'));
    cancel.type = 'button';
    cancel.id = WebLeaving.DIALOG_ID + '-cancel';
    cancel.className = 'secondary';
    go.addEventListener('click', function (): void {
      // Only a Continue is kept; Cancel never reaches this line.
      if (box && box.checked) {
        WebLeaving.remember(env, url);
      }
      dialog.close();
      WebLeaving.go(env, url, target);
    });
    cancel.addEventListener('click', function (): void {
      dialog.close();
    });
    // A press on the backdrop is the dialog itself: Cancel.
    dialog.addEventListener('click', function (event: Json): void {
      if (event && event.target === dialog) {
        dialog.close();
      }
    });
    dialog.addEventListener('close', function (): void {
      dialog.remove();
    });
    doc.body.appendChild(dialog);
    dialog.showModal();
    cancel.focus();
  }

  /**
   * Handles a press: holds one on a link that leaves and asks first.
   *
   * @param env - the browser's objects
   * @param t - the page's translator, or nothing
   * @param event - the click or auxclick
   * @param markedOnly - true where only a link carrying
   *   `data-sts-leaving="ask"` is asked about, and then about every outside
   *   site, the trusted hosts unread
   * @returns true when the press was held
   */
  static onPress(env: Json, t: Json, event: Json,
                 markedOnly?: boolean): boolean {
    if (!event || event.defaultPrevented ||
        (event.button !== 0 && event.button !== 1 &&
         event.button !== undefined)) {
      return false;
    }
    // ALT-CLICK SAVES THE TARGET rather than going there, so it is left to
    // the browser: replaying it as a navigation would do something else.
    if (event.altKey) {
      return false;
    }
    const start = event.target;
    // `a` matches an SVG `<a>` as well, whose address may be `xlink:href`.
    const link = start && typeof start.closest === 'function'
      ? start.closest('a, area') : null;
    const href = WebLeaving.hrefOf(link);
    if (!link || !href || link.hasAttribute('download')) {
      return false;
    }
    if (markedOnly && String(link.getAttribute(WebLeaving.MARK_ATTRIBUTE) ||
        '') !== WebLeaving.MARK_VALUE) {
      return false;
    }
    const facts = WebLeaving.facts(env.document);
    const decision = WebLeaving.decide(href, env.location.href, facts.own,
                                       markedOnly ? [] : facts.trusted);
    if (!decision.leaves) {
      return false;
    }
    // KEPT BY AN EARLIER CONTINUE (#2982): the browser follows the link as
    // it would have, in the window it would have, and nothing is held.
    if (WebLeaving.remembered(env, decision.url)) {
      return false;
    }
    event.preventDefault();
    if (typeof event.stopPropagation === 'function') {
      event.stopPropagation();
    }
    WebLeaving.show(env, t, decision.url, WebLeaving.targetOf(event, link));
    return true;
  }

  /**
   * Puts the notice in front of every link on the document that leaves
   * this service. Once per page.
   *
   * @param env - the browser's objects: `document`, `window`, `location`,
   *   `sessionStorage`
   * @param translator - answers the page's current translator
   * @param subject - answers the subject the page signed in as, '' for
   *   nobody; a page that knows nobody passes none
   */
  static install(env: Json, translator: () => Json,
                 subject?: () => string): void {
    const doc = env && env.document;
    if (!doc || typeof doc.addEventListener !== 'function' ||
        doc.stsLeavingInstalled) {
      return;
    }
    doc.stsLeavingInstalled = true;
    if (typeof subject === 'function') {
      doc.stsLeavingSubject = subject;
    }
    const handle = function (event: Json): void {
      WebLeaving.onPress(env, translator ? translator() : null, event);
    };
    doc.addEventListener('click', handle, true);
    doc.addEventListener('auxclick', handle, true);
  }

  /**
   * Puts the notice in front of the links a page marks as its own outside
   * links (`data-sts-leaving="ask"`), and no other: the sign-in surfaces,
   * whose other links may be a protocol's hand-off. Once per page; where
   * `install()` is on the same document it answers those links itself.
   *
   * @param env - the browser's objects: `document`, `window`, `location`
   * @param translator - answers the page's current translator
   */
  static installMarked(env: Json, translator: () => Json): void {
    const doc = env && env.document;
    if (!doc || typeof doc.addEventListener !== 'function' ||
        doc.stsLeavingMarkedInstalled) {
      return;
    }
    doc.stsLeavingMarkedInstalled = true;
    const handle = function (event: Json): void {
      if (doc.stsLeavingInstalled) {
        return;
      }
      WebLeaving.onPress(env, translator ? translator() : null, event, true);
    };
    doc.addEventListener('click', handle, true);
    doc.addEventListener('auxclick', handle, true);
  }
}

export = WebLeaving;
