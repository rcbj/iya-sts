// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_authn_login.ts
//
// ---------------------------------------------------------------------------
// THE SIGN-IN SCREEN, DRAWN IN THE BROWSER (#571, 2026-10-12).
//
// `/authn/login` was drawn by `authn.ts`'s `loginPage()` until #571. This is
// its renderer now: the screen's body drawn from `GET
// /authn-api/pending/{id}`'s view (`Authn.screenView()`) in the page's
// language, from the `authn` catalog namespace #539 wrote for this page,
// word for word, and with the element ids every test, password manager and
// person's muscle memory knows (`username`, `password`, `kc-login`,
// `kc-cancel`, `kc-anonymous`, `use_webauthn`, `webauthn_only`,
// `remember_browser`, `wa-passkey-go`, `kc-email-code`, `kc-email-link`,
// `wallet-signin`, `siop-signin`, `wallet-mfa-note`, `wallet-withheld`,
// and since #1051 `kc-certificate` and `certificate-mfa-note`).
//
// THE VIEW IS LANGUAGE-FREE AND THE DECISIONS ARE THE SERVER'S: which doors,
// which boxes checked and disabled, which partner buttons — each is a fact
// of the view, and this module only chooses the words for it. The form is
// the runtime's to send (`web_authn.ts`), each button the act its `action`
// names, so nothing here posts anywhere by itself.
//
// SCRIPT IS REQUIRED (rcbj on #569): the shell's `<noscript>` says so, and
// nothing here is a fallback for a browser without it.
//
// A `web_` MODULE: it requires nothing and logs nothing — it runs in a
// browser, and in node where `tests/web_surfaces.js` draws it from the same
// view to compare.
// ---------------------------------------------------------------------------

// The console's prose fold (`WebKit.note()`), the standard collapsible
// text the sign-out page uses too: a paragraph longer than a line becomes a
// `<details>` whose summary is its first sentence (rcbj, 2026-10-12).
import kit = require('../admin-ui/web_kit');
import WebSaid = require('../common/web_said');

type Json = any;

/**
 * The sign-in screen's renderer. A static utility class.
 */
class WebAuthnLogin {
  /**
   * Escapes text for HTML, as `Html.esc()` does.
   *
   * @param value - anything
   * @returns the escaped text
   */
  static esc(value: unknown): string {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /**
   * The opening of a box's label: `chk`, and `off` beside it where the box
   * is disabled, which the card draws greyed (#608). THE BOXES SHARE ONE ROW
   * (rcbj, 2026-12-19): each label is a few words and its whole sentence —
   * what the box does, and any demand that ticked or greyed it — is the
   * label's `title`, so the card fits on one screen. A sentence that is a
   * WARNING rather than a description stays drawn under the row
   * (`keyNotes()`), because a tooltip is not something everybody sees.
   *
   * @param disabled - whether the box in it is disabled
   * @param title - the box's whole sentence, as plain text
   * @returns the label's opening tag
   */
  static chk(disabled: boolean, title: string): string {
    return '<label class="chk' + (disabled ? ' off' : '') + '" title="' +
      WebAuthnLogin.esc(title) + '">';
  }

  /**
   * The two passkey boxes, the policy's sentences and the demands' notes —
   * `loginPage()`'s rules, each a fact of the view. Each box is drawn with
   * its short label; the sentences are its title (`chk()`).
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup
   */
  static keyBoxes(v: Json, t: Json): string {
    const keys = v.keys || {};
    const d = v.demands || {};
    const chk = WebAuthnLogin.chk;
    let out = keys.enabled ? '' : chk(true, t.text('authn.login.passkeysOff')) +
      '<input type="checkbox" disabled> ' +
      t.html('authn.login.passkeysOffShort') + '</label>';
    if (keys.enabled && keys.mfaAllowed) {
      // A box CHECKED by a demand is disabled too, but it is in force rather
      // than unavailable, so it is not greyed.
      const title = t.text('authn.login.keySecond') +
        (d.passwordless ? t.text('authn.login.keySecondNotAvailable') : '') +
        (d.key ? (d.mfa ? t.text('authn.login.keySecondRequiredSecond')
                        : t.text('authn.login.keySecondRequired')) : '');
      out += chk(!!d.passwordless, title) + '<input type="checkbox" ' +
        'id="use_webauthn" name="use_webauthn" value="1"' +
        (d.mfa || d.key ? ' checked disabled' : '') +
        (d.passwordless ? ' disabled' : '') + '> ' +
        t.html('authn.login.keySecondShort') + '</label>' +
        (d.mfa || d.key
          ? '<input type="hidden" name="use_webauthn" value="1">' : '');
    } else if (keys.enabled) {
      out += chk(true, t.text('authn.login.keySecondOff')) +
        '<input type="checkbox" disabled> ' +
        t.html('authn.login.keySecondShort') + '</label>';
    }
    if (keys.enabled && keys.primaryAllowed && !v.locked) {
      const title = t.text('authn.login.keyOnly') +
        (d.key && !d.mfa ? t.text('authn.login.keyOnlyAccepted') : '') +
        (d.mfa ? t.text('authn.login.keyOnlyNotAvailable') : '') +
        (d.passwordless
          ? (d.via ? t.text('authn.login.keyOnlyRequiredRelationship',
                            { name: d.via })
                   : t.text('authn.login.keyOnlyRequiredApplication'))
          : '');
      out += chk(!!d.mfa, title) + '<input type="checkbox" ' +
        'id="webauthn_only" name="webauthn_only" value="1"' +
        (d.mfa ? ' disabled' : '') +
        (d.passwordless ? ' checked disabled' : '') + '> ' +
        t.html('authn.login.keyOnlyShort') + '</label>' +
        (d.passwordless
          ? '<input type="hidden" name="webauthn_only" value="1">' : '');
    } else if (keys.enabled) {
      out += chk(true, t.text('authn.login.keyOnlyOff')) +
        '<input type="checkbox" disabled> ' +
        t.html('authn.login.keyOnlyShort') + '</label>';
    }
    return out;
  }

  /**
   * The passkey sentences that are warnings rather than descriptions of a
   * box, drawn in full under the row of boxes: a tooltip is not seen on a
   * touch screen, and these change what the person should do.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup, or ''
   */
  static keyNotes(v: Json, t: Json): string {
    const keys = v.keys || {};
    const d = v.demands || {};
    if (!keys.enabled) {
      return '';
    }
    if (keys.primaryAllowed && !v.locked) {
      // ONE FIXED LINE FOR EVERYBODY (ASVS 5.0.0 6.3.8), where a name that
      // holds no passkey was told so once it was typed: in product that
      // name now meets a ceremony that finds nothing, so the way on is
      // said here, before anything is typed. Not where the password is
      // not offered, nor in development, which enrols one on first use.
      return v.verifiesCredentials && v.password && !d.passwordless
        ? '<p class="sub" id="no-passkey-note">' +
          t.html('authn.login.noPasskeyUsePassword') + '</p>'
        : '';
    }
    return d.passwordless
      ? '<p class="sub" id="key-only-cannot-complete">' +
        t.html('authn.login.keyOnlyCannotComplete', { name: d.via || '' }) +
        '</p>'
      : '';
  }

  /**
   * Every box of the screen on one row, then the notes that must stay
   * visible.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup
   */
  static boxes(v: Json, t: Json): string {
    const inner = WebAuthnLogin.keyBoxes(v, t) +
      WebAuthnLogin.rememberBox(v, t) + WebAuthnLogin.roleBox(v, t);
    return (inner ? '<div class="chkrow">' + inner + '</div>' : '') +
      WebAuthnLogin.keyNotes(v, t);
  }

  /**
   * "Remember this browser" (#265), where the realm offers it, ticked
   * where it was chosen earlier in this browser session (#3610).
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup, or ''
   */
  static rememberBox(v: Json, t: Json): string {
    return v.remember
      ? WebAuthnLogin.chk(false, t.text('authn.login.remember') + ' ' +
                                 t.text('authn.login.rememberNote')) +
        '<input type="checkbox" id="remember_browser" ' +
        'name="remember_browser" value="1"' +
        (v.rememberChosen ? ' checked' : '') + '> ' +
        t.html('authn.login.rememberShort') + '</label>'
      : '';
  }

  /**
   * "Choose roles for this sign-in" (#1072), where the realm and the
   * application offer dynamic roles. Ticked, the roles this person may
   * choose are shown once they have signed in.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup, or ''
   */
  static roleBox(v: Json, t: Json): string {
    return v.chooseRoles
      ? WebAuthnLogin.chk(false, t.text('authn.login.chooseRoles') + ' — ' +
                                 t.text('authn.login.chooseRolesNote')) +
        '<input type="checkbox" id="choose_roles" ' +
        'name="choose_roles" value="1"> ' +
        t.html('authn.login.chooseRolesShort') + '</label>'
      : '';
  }

  /**
   * The form: the username, the password, the boxes and the buttons — or,
   * where the application allows nothing on this screen, only Cancel.
   *
   * @param v - the view
   * @param t - the translator
   * @param ctx - the context: `autofill` false after a refused passkey
   * @returns the markup
   */
  static form(v: Json, t: Json, ctx: Json): string {
    const esc = WebAuthnLogin.esc;
    if (!v.screen) {
      const nav = v.certificate && v.certificate.signInAction
        ? '<form method="post" id="kc-certificate-nav" action="' +
          esc(String(v.certificate.signInAction)) + '">' +
          '<input type="hidden" name="navigationToken" ' +
          'id="navigation-token" value=""><div class="row"><button ' +
          'type="submit" id="kc-certificate-nav-go">' +
          t.html('authn.options.certificateHandoffButton') +
          '</button></div></form>'
        : '';
      return nav + '<form method="post" action="/authn/login"><p ' +
        'class="sub">' + t.html('authn.login.noScreen') + '</p><div ' +
        'class="row"><button type="submit" id="kc-cancel" name="action" ' +
        'value="cancel" class="secondary">' + t.html('authn.login.cancel') +
        '</button></div></form>' + WebAuthnLogin.registerLink(v, t);
    }
    const autofill = v.passkey && !(ctx && ctx.autofill === false);
    const email = v.email || {};
    // A PASSKEY WITH NO USERNAME, REQUIRED (#608): no username field and no
    // Sign In — the passkey button is the way in, beside Cancel.
    if (v.usernameless) {
      return '<form method="post" action="/authn/login">' +
        (v.fingerprint
          ? '<input type="hidden" name="device_fp" id="device-fp" value="">'
          : '') +
        WebAuthnLogin.boxes(v, t) +
        '<div class="row"><button type="submit" id="wa-passkey-go" ' +
        'name="action" value="passkey">' + t.html('authn.login.passkey') +
        '</button><button type="submit" id="kc-cancel" name="action" ' +
        'value="cancel" class="secondary">' + t.html('authn.login.cancel') +
        '</button></div></form>' + WebAuthnLogin.registerLink(v, t);
    }
    // THE PASSKEY WITH NO USERNAME LEADS (ASVS 5.0.0 6.3.8, 2026-11-30): it
    // names nobody, so it is the passkey sign-in that tells nobody anything
    // about an account, and the named passwordless box below is for a
    // passkey that is not discoverable. A FORM OF ITS OWN, above the main
    // one, so that Enter in the username field still means Sign In (a
    // form's default button is its first submit button); the runtime reads
    // the boxes it sends by id, wherever they are.
    return (v.passkey
        ? '<form method="post" action="/authn/login" id="passkey-first">' +
          '<div class="row"><button type="submit" id="wa-passkey-go" ' +
          'name="action" value="passkey">' + t.html('authn.login.passkey') +
          '</button></div></form>'
        : '') +
      '<form method="post" action="/authn/login">' +
      (v.fingerprint
        ? '<input type="hidden" name="device_fp" id="device-fp" value="">'
        : '') +
      '<label for="username">' + t.html('authn.login.username') +
      '</label><input type="text" id="username" name="username" ' +
      // `webauthn` LAST in the token list (HTML's autofill detail tokens):
      // the field offers this realm's passkeys where the browser supports
      // conditional mediation, and is an ordinary username field elsewhere.
      'autocomplete="username' + (autofill ? ' webauthn' : '') + '" ' +
      (v.locked ? 'readonly ' : 'autofocus ') + 'value="' + esc(v.hint) +
      '">' +
      (v.password
        ? '<label for="password">' + t.html('authn.login.password') +
          '</label><input type="password" id="password" name="password" ' +
          'autocomplete="current-password">'
        : '') +
      WebAuthnLogin.boxes(v, t) +
      '<div class="row"><button type="submit" id="kc-login" name="action" ' +
      'value="login">' + t.html('authn.login.signIn') + '</button>' +
      (v.anonymous
        ? '<button type="submit" id="kc-anonymous" name="action" ' +
          'value="anonymous" class="secondary" title="' +
          esc(t.text('authn.login.anonymousTitle')) + '">' +
          t.html('authn.login.anonymous') + '</button>'
        : '') +
      '<button type="submit" id="kc-cancel" name="action" value="cancel" ' +
      'class="secondary">' + t.html('authn.login.cancel') +
      '</button></div>' +
      // A PASSKEY AND NO USERNAME (#474) is the form above this one since
      // 2026-11-30, leading the screen.
      WebAuthnLogin.certificateRow(v, t) +
      (email.code || email.link
        ? '<div class="row">' +
          (email.code
            ? '<button type="submit" id="kc-email-code" name="action" ' +
              'value="email-code" class="secondary">' +
              t.html('authn.login.emailCode') + '</button>' : '') +
          (email.link
            ? '<button type="submit" id="kc-email-link" name="action" ' +
              'value="email-link" class="secondary">' +
              t.html('authn.login.emailLink') + '</button>' : '') +
          '</div>'
        : '') +
      '</form>' + WebAuthnLogin.registerLink(v, t);
  }

  /**
   * A link to registration, only when discovery said a door is on.
   * Absent, this is '' and the sign-in page is unchanged.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the link, or ''
   */
  static registerLink(v: Json, t: Json): string {
    const reg = v && v.registration;
    if (!reg || (!reg.native && !reg.social)) {
      return '';
    }
    return '<p class="meta"><a href="/authn/register" ' +
      'id="authn-register">' + t.html('authn.login.register') + '</a></p>';
  }

  /**
   * "Continue as <name> with your certificate" (#1051), where the view
   * offers the TLS client certificate on the connection: a button of the
   * form, so it carries "Remember this browser", and the runtime sends it
   * to `…/certificate`. The name is the view's, escaped by the translator.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup, or ''
   */
  static certificateRow(v: Json, t: Json): string {
    const c = v.certificate;
    // THE HANDOFF (#2012): no certificate yet, and a listener that asks for
    // one. A plain link, because the browser has to make a new connection
    // there for the smart card to sign; the listener sends it back here.
    if (c && !c.name && c.proof && c.handoffAction) {
      return '<div class="row cert">' +
        kit.note(t.html('authn.options.certificateHandoff') +
          (c.mfaNote ? ' <span id="certificate-mfa-note">' +
                       t.html('authn.options.certificateMfaNote') + '</span>'
                     : '')) +
        (c.refused ? kit.note('<span id="certificate-handoff-refused">' +
                              WebAuthnLogin.esc(String(c.refused)) +
                              '</span>') : '') +
        '<form method="post" action="' +
        WebAuthnLogin.esc(String(c.handoffAction)) + '">' +
        '<input type="hidden" name="proof" value="' +
        WebAuthnLogin.esc(String(c.proof)) + '">' +
        '<button type="submit" id="kc-certificate-handoff" class="fedbtn">' +
        t.html('authn.options.certificateHandoffButton') +
        '</button></form></div>';
    }
    if (c && !c.name && c.handoff) {
      return '<div class="row cert">' +
        kit.note(t.html('authn.options.certificateHandoff') +
          (c.mfaNote ? ' <span id="certificate-mfa-note">' +
                       t.html('authn.options.certificateMfaNote') + '</span>'
                     : '')) +
        (c.refused ? kit.note('<span id="certificate-handoff-refused">' +
                              WebAuthnLogin.esc(String(c.refused)) +
                              '</span>') : '') +
        '<a id="kc-certificate-handoff" class="fedbtn" href="' +
        WebAuthnLogin.esc(String(c.handoff)) + '">' +
        t.html('authn.options.certificateHandoffButton') + '</a></div>';
    }
    if (!c || !c.name) {
      return '';
    }
    return '<div class="row cert">' +
      kit.note(t.html('authn.options.certificate') +
        (c.mfaNote ? ' <span id="certificate-mfa-note">' +
                     t.html('authn.options.certificateMfaNote') + '</span>'
                   : '')) +
      '<button type="submit" id="kc-certificate" name="action" ' +
      'value="certificate" class="secondary">' +
      t.html('authn.options.certificateButton', { name: String(c.name) }) +
      '</button></div>';
  }

  /**
   * A list of partner buttons under a sentence. The consumer and social
   * providers (#565) come first, as a group of their own and each as
   * "Continue with …", text only: a provider's mark is under its own brand
   * rules, which is a decision this screen has not taken.
   *
   * @param links - `[{ label, protocolLabel, peer, href, category }]`
   * @param blurb - the sentence, HTML
   * @param t - the translator, for the consumer providers' buttons
   * @returns the markup
   */
  static partnerButtons(links: Json[], blurb: string, t?: Json): string {
    const esc = WebAuthnLogin.esc;
    const all = links || [];
    const consumer = all.filter(function (one: Json): boolean {
      return one.category === 'consumer';
    });
    const enterprise = all.filter(function (one: Json): boolean {
      return one.category !== 'consumer';
    });
    const social = consumer.length
      ? '<div class="social">' + consumer.map(function (one: Json): string {
          return '<a class="fedbtn" href="' + esc(one.href) + '">' +
            (t ? t.html('authn.options.continueWith',
                        { provider: String(one.label) })
               : esc(one.label)) + '</a>';
        }).join('') + '</div>'
      : '';
    return '<div class="fed">' + kit.note(blurb) + social +
      enterprise.map(function (one: Json): string {
        return '<a class="fedbtn" href="' + esc(one.href) + '">' +
          esc(one.label) + '<span>' + esc(one.protocolLabel) +
          (one.peer ? ' · ' + esc(one.peer) : '') + '</span></a>';
      }).join('') + '</div>';
  }

  /**
   * The partners, the Kerberos door and the wallet, each where offered.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the markup
   */
  static doors(v: Json, t: Json): string {
    const esc = WebAuthnLogin.esc;
    let out = '';
    const p = v.partners;
    if (p && p.options && p.options.length) {
      out += WebAuthnLogin.partnerButtons(p.options,
        p.kind === 'own-many' ? t.html('authn.options.federatedOwnMany')
          : (p.kind === 'own-one' ? t.html('authn.options.federatedOwnOne')
                                  : t.html('authn.options.federatedAny')), t);
    }
    // THE KERBEROS AND WALLET BUTTONS SHARE ONE ROW (rcbj, 2026-12-19,
    // #3000), as the boxes above do: each button's blurb — what the door
    // is and when it works — is its `title`, and a door WITHHELD keeps its
    // sentence as a line, because it says why a door is missing. The
    // wallet's "a second factor follows" stays drawn under the row: it
    // changes what happens next, and a tooltip is not seen on a touch
    // screen.
    const k = v.kerberos;
    const w = v.wallet;
    const buttons: string[] = [];
    let after = '';
    if (k && k.state === 'withheld-key') {
      out += '<div class="fed"><p>' +
        t.html('authn.options.kerberosWithheldKey') + '</p></div>';
    } else if (k && k.state === 'withheld-mfa') {
      out += '<div class="fed"><p>' +
        t.html('authn.options.kerberosWithheldMfa') + '</p></div>';
    } else if (k) {
      buttons.push('<a class="fedbtn" href="' + esc(k.href) + '" title="' +
        esc(t.text('authn.options.kerberos')) + '">' +
        t.html('authn.options.kerberosButton') +
        '<span>SPNEGO &middot; RFC 4559</span></a>');
    }
    if (w && w.state === 'withheld') {
      out += '<div class="fed"><p id="wallet-withheld">' +
        t.html('authn.options.walletWithheld') + '</p></div>';
    } else if (w) {
      buttons.push('<a class="fedbtn" id="wallet-signin" href="' +
        esc(w.href) + '" title="' + esc(t.text('authn.options.wallet')) +
        '">' + t.html('authn.options.walletButton') +
        '<span>OpenID4VP &middot; Digital Credentials API</span></a>');
      if (w.siop) {
        buttons.push('<a class="fedbtn" id="siop-signin" href="' +
          esc(w.siop) + '" title="' + esc(t.text('authn.options.wallet')) +
          '">' + t.html('authn.options.siopButton') +
          '<span>SIOPv2 &middot; ' + t.html('authn.options.siopNote') +
          '</span></a>');
      }
      after = w.mfaNote
        ? '<p class="note" id="wallet-mfa-note">' +
          t.html('authn.options.walletMfaNote') + '</p>'
        : '';
    }
    if (buttons.length) {
      out += '<div class="fed doors"><div class="doorrow">' +
        buttons.join('') + '</div>' + after + '</div>';
    }
    return out;
  }

  /**
   * One note of the folded foot, drawn whole (the fold around them is the
   * one arrow).
   *
   * @param html - the note as HTML
   * @returns the markup
   */
  static metaNote(html: string): string {
    return '<p class="note">' + html + '</p>';
  }

  /**
   * The protocol's own rows: parameter names and values, drawn as they are.
   *
   * @param details - `[{ label, value, note }]`
   * @returns the markup
   */
  static details(details: Json[]): string {
    const esc = WebAuthnLogin.esc;
    return (details || []).map(function (d: Json): string {
      return '<div>' + esc(d.label) + ': <code>' + esc(d.value) + '</code>' +
        (d.note ? ' (' + esc(d.note) + ')' : '') + '</div>';
    }).join('');
  }

  // THE POST-QUANTUM PANEL (#946): what a person reads when the passkey they
  // used is classical and the application requires a post-quantum one —
  // which a platform answering "no credential found" never said. In the
  // page's language; the refusal's own sentence, above it, stays English
  // (#539). The link is the view's: registration on the account page where
  // passkeys may be registered here. Shared by the screen and the passkey
  // step's page.
  /**
   * The post-quantum panel, or ''.
   *
   * @param help - the view's `{ register }`, or null
   * @param t - the translator
   * @returns the markup
   */
  static postQuantumPanel(help: Json, t: Json): string {
    if (!help) {
      return '';
    }
    const esc = WebAuthnLogin.esc;
    return '<div class="warn" id="authn-post-quantum-required">' +
      '<p><strong>' + t.html('authn.pqRequired.heading') + '</strong></p>' +
      '<p>' + t.html('authn.pqRequired.text') + '</p>' +
      '<p>' + t.html('authn.pqRequired.how') + '</p>' +
      (help.register
        ? '<p><a id="authn-post-quantum-register" href="' +
          esc(help.register) + '">' + t.html('authn.pqRequired.register') +
          '</a></p>' : '') + '</div>';
  }

  // THE SECOND SIGN-IN'S NOTICE (#1302). The OpenID Foundation's
  // oidcc-prompt-login and oidcc-max-age-1 ask the reviewer to see the person
  // "asked to login for a second time", and a screen identical to the first
  // sign-in did not show it. The view's `reauthentication` is the
  // authorization endpoint's reason, carried on the pending record; any
  // value without a sentence draws nothing.
  /**
   * The one-line notice of a forced second sign-in, or ''.
   *
   * @param reason - the view's `reauthentication`: `prompt_login`,
   *   `max_age` or ''
   * @param t - the translator
   * @returns the markup
   */
  static reauthentication(reason: Json, t: Json): string {
    const key = reason === 'prompt_login' ? 'authn.login.reauthPromptLogin'
      : (reason === 'max_age' ? 'authn.login.reauthMaxAge' : '');
    return key ? '<div class="warn" id="authn-reauthentication">' +
                 t.html(key) + '</div>' : '';
  }

  /**
   * The sign-in screen's body, under the chooser.
   *
   * @param view - `GET /authn-api/pending/{id}`'s view
   * @param ctx - the surface's context: `t`, and `error` — an act's
   *   refusal, in the page's language — and `autofill`
   * @returns the body
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const v = view || {};
    const esc = WebAuthnLogin.esc;
    // The view's sentence in the page's language where it carried its
    // catalog message (#2006, `refusal`), and the act's, which the runtime
    // has already drawn so.
    const error = [(v.refusal && WebSaid.saidWith(t, v.refusal)) ||
                   String(v.error || ''), String((ctx && ctx.error) || '')]
      .filter(Boolean).join(' ');
    return '<h1>' + t.html('authn.login.heading') + '</h1>' +
      '<p class="sub">' + t.html('authn.login.at', { base: String(v.base) }) +
      '</p>' +
      // WHY A PERSON WITH A SESSION IS ASKED AGAIN (#1302): one line, the
      // application's `prompt=login` or its `max_age`, so the screen is
      // told apart from a first sign-in. Nothing on a first sign-in.
      WebAuthnLogin.reauthentication(v.reauthentication, t) +
      (error ? '<div class="err" id="authn-error">' + esc(error) + '</div>'
             : '') +
      // A CLASSICAL PASSKEY REFUSED WHERE A POST-QUANTUM ONE IS REQUIRED
      // (#946), after its ceremony: the panel, under the sentence.
      WebAuthnLogin.postQuantumPanel(v.postQuantumRequired, t) +
      (v.locked ? '<p class="sub">' + t.html('authn.login.linkAccount',
                                             { name: String(v.locked) }) +
                  '</p>' : '') +
      WebAuthnLogin.form(v, t, ctx) +
      (v.forgot ? '<p class="meta"><a href="' + esc(v.forgot) + '">' +
                  t.html('authn.login.forgot') + '</a></p>' : '') +
      WebAuthnLogin.doors(v, t) +
      // THE FOOT IS ONE FOLD, CLOSED (rcbj, 2026-12-19, #3000): what this
      // service checks, the protocol and the request's parameters are for
      // somebody diagnosing a sign-in, not for the person signing in, and
      // drawn open they made the card taller than a screen. Inside it each
      // note is drawn whole — one arrow opens everything, rather than a
      // fold of folds (`kit.note()` is the screen's other explanations').
      '<details class="meta fold" id="authn-meta"><summary>' +
      t.html('authn.login.metaSummary') + '</summary><div class="foldbody">' +
      (v.verifiesCredentials
        ? WebAuthnLogin.metaNote(t.html('authn.login.metaChecked')) +
          WebAuthnLogin.metaNote(
            t.html('authn.login.metaPasswordlessChecked'))
        : WebAuthnLogin.metaNote(t.html('authn.login.metaUnchecked')) +
          WebAuthnLogin.metaNote(
            t.html('authn.login.metaPasswordlessUnchecked'))) +
      '<div>' + t.html('authn.login.signingInFor',
                       { protocol: String(v.protocol) }) + '</div>' +
      (v.passkey
        ? WebAuthnLogin.metaNote(t.html('authn.login.metaPasskey')) : '') +
      WebAuthnLogin.details(v.details) + '</div></details>';
  }

  /**
   * The document's title.
   *
   * @param view - the view
   * @param ctx - the context
   * @returns the title, as text
   */
  static title(view: Json, ctx: Json): string {
    void view;
    return ctx.t.text('authn.login.title');
  }

  /**
   * The registration page's title.
   *
   * @param view - the view
   * @param ctx - the context
   * @returns the title
   */
  static registerTitle(view: Json, ctx: Json): string {
    void view;
    const t = ctx && ctx.t;
    return t ? t.text('authn.register.title') : 'Register';
  }

  /**
   * The registration page (#1395). Native registration is email first:
   * step 1 is one address box; step 2, reached from the mailed link, is
   * the name, the password and the consent boxes, with no address box (the
   * link's is used). Social registration keeps its own name boxes, consent
   * boxes and one form per provider. No account is created by a document
   * POST: the script sends the JSON.
   *
   * @param view - discovery, ceremonyStatus and signupStep (1 or 2)
   * @param ctx - the context
   * @returns the body
   */
  static registerPage(view: Json, ctx: Json): string {
    const v = view || {};
    const t = (ctx && ctx.t) || {
      html: function (): string { return ''; },
      text: function (): string { return ''; }
    };
    const esc = WebAuthnLogin.esc;
    const status = v.ceremonyStatus
      ? '<p id="reg-status">' + t.html('authn.register.status') + ' ' +
        esc(v.ceremonyStatus) + '</p>'
      : '';
    const nativeOn = v.nativeRegistration === true;
    const socialOn = v.socialRegistration === true;
    const tail = '<noscript><p>' + t.html('authn.register.needsScript') +
      '</p></noscript>';
    const heading = '<h1>' + t.html('authn.register.heading') + '</h1>' +
      status;
    if (nativeOn && v.signupStep === 2) {
      return heading + '<p class="sub">' +
        t.html('authn.register.finishLead') + '</p>' +
        WebAuthnLogin.registerNames(t, false) +
        WebAuthnLogin.registerConsent(v, t) +
        WebAuthnLogin.registerForm(v, t) + tail;
    }
    const start = nativeOn ? WebAuthnLogin.registerStart(t) : '';
    // THE CONSENT BOXES ARE SHARED (#1395's review): a provider button
    // sends them as the native form does, so a realm that requires terms
    // or privacy consent can be registered with at a provider at all.
    const social = socialOn
      ? WebAuthnLogin.registerNames(t, true) +
        WebAuthnLogin.registerConsent(v, t) +
        WebAuthnLogin.registerProviders(v, t)
      : '';
    const off = nativeOn || socialOn ? '' : '<p class="sub">' +
      t.html('authn.register.unavailable') + '</p>';
    return heading + off + start + social + tail;
  }

  /**
   * Step 1 of native registration: one address box. The script
   * intercepts the submit.
   *
   * @param t - the translator
   * @returns the form
   */
  static registerStart(t: Json): string {
    return '<form method="post" action="/authn/register" id="reg-start">' +
      '<p class="sub">' + t.html('authn.register.startLead') + '</p>' +
      '<label for="reg-start-mail">' + t.html('authn.register.mail') +
      '</label><input type="email" id="reg-start-mail" name="mail" ' +
      'autocomplete="email">' +
      '<div class="row"><button type="submit" id="reg-start-submit" ' +
      'name="step" value="start">' + t.html('authn.register.startSubmit') +
      '</button></div></form>';
  }

  /**
   * Step 2's password and submit. The script intercepts the submit.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the form
   */
  static registerForm(v: Json, t: Json): string {
    void v;
    return '<form method="post" action="/authn/register" id="reg-native">' +
      '<label for="reg-password">' + t.html('authn.login.password') +
      '</label><input type="password" id="reg-password" name="password" ' +
      'autocomplete="new-password">' +
      '<div class="row"><button type="submit" id="reg-submit">' +
      t.html('authn.register.submit') + '</button></div></form>';
  }

  /**
   * The terms, privacy and marketing boxes, above both the native form
   * and the provider buttons. A box's value is the version it accepts,
   * so accepting a notice the realm has since changed is refused.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the boxes
   */
  static registerConsent(v: Json, t: Json): string {
    const esc = WebAuthnLogin.esc;
    const box = function (id: string, name: string, notice: Json,
                         key: string): string {
      if (!notice || notice.required !== true) {
        return '';
      }
      const url = String(notice.url || '');
      const link = /^https?:\/\//i.test(url)
        ? ' <a href="' + esc(url) + '" rel="noopener noreferrer" ' +
          'target="_blank">' + esc(url) + '</a>'
        : '';
      return '<label class="chk"><input type="checkbox" id="' + id +
        '" name="' + name + '" value="' + esc(notice.version || '') +
        '"> ' + t.html(key) + link + '</label>';
    };
    const marketing = v.marketingOffered === true
      ? '<label class="chk"><input type="checkbox" id="reg-marketing" ' +
        'name="marketing" value="1"> ' +
        t.html('authn.register.marketing') + '</label>'
      : '';
    return box('reg-terms', 'termsVersion', v.terms,
               'authn.register.terms') +
      box('reg-privacy', 'privacyVersion', v.privacy,
          'authn.register.privacy') + marketing;
  }

  /**
   * The name fields: native step 2's, without an address box, and a
   * social start's, with one.
   *
   * @param t - the translator
   * @param withMail - whether to draw the address box
   * @returns the inputs
   */
  static registerNames(t: Json, withMail: boolean): string {
    const mail = withMail
      ? '<label for="reg-mail">' + t.html('authn.register.mail') +
        '</label><input type="email" id="reg-mail" name="mail">'
      : '';
    return '<label for="reg-username">' + t.html('authn.login.username') +
      '</label><input type="text" id="reg-username" name="username" ' +
      'autocomplete="username">' +
      '<label for="reg-sn">' + t.html('authn.register.sn') +
      '</label><input type="text" id="reg-sn" name="sn">' +
      '<label for="reg-given">' + t.html('authn.register.givenName') +
      '</label><input type="text" id="reg-given" name="givenName">' +
      '<label for="reg-cn">' + t.html('authn.register.cn') +
      '</label><input type="text" id="reg-cn" name="cn">' + mail;
  }

  /**
   * One form per provider. The script reads the name fields above.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the forms
   */
  static registerProviders(v: Json, t: Json): string {
    const esc = WebAuthnLogin.esc;
    const rows = Array.isArray(v.providers) ? v.providers : [];
    return rows.map(function (row: Json): string {
      const id = String((row && row.id) || '');
      const name = String((row && row.name) || id);
      return '<form method="post" action="/authn/register">' +
        '<button type="submit" name="provider" value="' + esc(id) +
        '">' + t.html('authn.register.with') + ' ' + esc(name) +
        '</button></form>';
    }).join('');
  }
}

export = WebAuthnLogin;
