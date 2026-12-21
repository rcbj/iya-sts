// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_authn_mfa.ts
//
// ---------------------------------------------------------------------------
// THE SECOND-FACTOR STEPS, DRAWN IN THE BROWSER (#572, 2026-10-12).
//
// `/authn/totp`, `/authn/webauthn`, `/authn/backup-code`,
// `/authn/password-factor` and `/authn/mfa-setup` were drawn by `authn.ts`
// until #572 (`totpPage()`, `webauthnPage()`, `backupCodePage()`,
// `passwordFactorPage()`, `mfaSetupPage()` and `mfaSetupTotpPage()`). These
// are their renderers now, over `GET /authn-api/mfa/{id}?page=`'s view
// (`Authn.mfaView()`), in the `authn` catalogs' words #539 wrote for those
// pages — word for word — and with the element ids every test knows
// (`code`, `totp-submit`, `backup-submit`, `password`,
// `password-factor-submit`, `wa-go`, `wa-choices`, `mfa-setup-totp`,
// `mfa-setup-webauthn`, `mfa-setup-ignore`, `mfa-setup-confirm`,
// `wallet-second-factor`, `password-second-factor`,
// `email-second-factor`).
//
// THE VIEW IS LANGUAGE-FREE AND THE DECISIONS ARE THE SERVER'S: which ways
// round the factor a page offers, whether the passkey ceremony registers or
// asserts, which passkeys a person chooses between. Every form is the
// runtime's to send (`web_authn.ts`), each button the act its `action`
// names; the passkey button runs the ceremony there.
//
// THE TOTP SET-UP'S QR CODE IS DRAWN HERE (`common/web_qr.ts`) from the
// `otpauth:` URI the view carries: no picture crosses the API.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import WebAuthnLogin = require('./web_authn_login');
import WebSaid = require('../common/web_said');
import WebQr = require('../common/web_qr');

type Json = any;

/**
 * The second-factor steps' renderers. A static utility class.
 */
class WebAuthnMfa {
  /**
   * The refusal an act left, and the problem the view carries, as one
   * `.err` box.
   *
   * @param ctx - the context: `error`
   * @param own - the view's own sentence, if any
   * @returns the markup, or ''
   */
  static error(ctx: Json, own?: string): string {
    const text = [String(own || ''), String((ctx && ctx.error) || '')]
      .filter(Boolean).join(' ');
    return text ? '<div class="err" id="authn-error">' +
                  WebAuthnLogin.esc(text) + '</div>' : '';
  }

  /**
   * The Start over control every step's page carries (rcbj, 2026-10-12):
   * a real button the runtime sends as the step's `start-over` act, which
   * ends the step and returns to the sign-in screen for the same request.
   * A form of its own, never inside another, so the button posts nothing
   * of the page's code or password boxes.
   *
   * @param t - the translator
   * @returns the markup
   */
  static startOver(t: Json): string {
    return '<form method="post" class="start-over"><div class="row">' +
      '<button type="submit" class="secondary" id="start-over" ' +
      'name="action" value="start-over">' +
      t.html('authn.startOver.button') + '</button></div>' +
      '<p class="sub">' + t.html('authn.startOver.note') + '</p></form>';
  }

  /**
   * A step's address on another of its pages.
   *
   * @param path - the page's path
   * @param v - the view
   * @returns the address
   */
  static href(path: string, v: Json): string {
    return path + '?mfa=' + encodeURIComponent(String(v.id || ''));
  }

  /**
   * The ways round the factor a page asks for, in the order each page drew
   * them.
   *
   * @param v - the view (`links`)
   * @param t - the translator
   * @param backupKey - the recovery-code link's message on this page
   * @returns the markup
   */
  static links(v: Json, t: Json, backupKey: string): string {
    const l = v.links || {};
    const href = WebAuthnMfa.href;
    let out = '';
    if (l.totp) {
      out += '<div><a href="' + href('/authn/totp', v) + '">' +
        t.html('authn.secondFactor.totpInstead') + '</a></div>';
    }
    if (l.webauthn) {
      out += '<div><a href="' + href('/authn/webauthn', v) + '">' +
        t.html('authn.secondFactor.passkeyInstead') + '</a></div>';
    }
    if (l.wallet) {
      out += '<div><a id="wallet-second-factor" href="' +
        href('/authn/wallet', v) + '">' +
        t.html('authn.secondFactor.walletInstead') + '</a></div>';
    }
    if (l.password) {
      out += '<div><a id="password-second-factor" href="' +
        href('/authn/password-factor', v) + '">' +
        t.html('authn.secondFactor.passwordInstead') + '</a></div>';
    }
    if (l.email === 'code' || l.email === 'link') {
      out += '<div><a id="email-second-factor" href="' +
        href(l.email === 'code' ? '/authn/email-code' : '/authn/email-link',
             v) + '">' +
        (l.email === 'code' ? t.html('authn.secondFactor.emailCodeInstead')
                            : t.html('authn.secondFactor.emailLinkInstead')) +
        '</a></div>';
    }
    if (l.backup && backupKey) {
      out += '<div><a href="' + href('/authn/backup-code', v) + '">' +
        t.html(backupKey) + '</a></div>';
    }
    return out;
  }

  /**
   * `/authn/totp`: the one-time code.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static totp(v: Json, ctx: Json): string {
    const t = ctx.t;
    const digits = Number((v.totp && v.totp.digits) || 6);
    const period = String((v.totp && v.totp.period) || 30);
    return '<h1>' + t.html('authn.totp.heading') + '</h1><p class="sub">' +
      t.html('authn.totp.sub', { name: String(v.username) }) + '</p>' +
      WebAuthnMfa.error(ctx) +
      '<form method="post" action="/authn/totp">' +
      '<label for="code">' + t.html('authn.totp.label', { digits: digits }) +
      '</label><input type="text" class="code" id="code" name="code" ' +
      'autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]*" ' +
      'maxlength="' + digits + '" autofocus placeholder="' +
      '0'.repeat(digits) + '">' +
      '<div class="row"><button type="submit" id="totp-submit" name="action" ' +
      'value="totp">' + t.html('authn.totp.signIn') + '</button></div>' +
      '</form>' + WebAuthnMfa.resync(v, t, digits) +
      WebAuthnMfa.startOver(t) + '<div class="meta"><div>' +
      t.html('authn.totp.meta', { period: period }) + '</div>' +
      WebAuthnMfa.links(v, t, 'authn.totp.backup') + '</div>';
  }

  // AN HOTP TOKEN OUT OF STEP (the #1955 review): two consecutive codes
  // resynchronise it (RFC 4226 section 7.4) and sign in, for somebody whose
  // only second factor is the token and who cannot reach the portal. Folded
  // away in a `<details>`, drawn only where the person holds one.
  /**
   * The two-code resynchronisation form of `/authn/totp`, or ''.
   *
   * @param v - the view
   * @param t - the translator
   * @param digits - the code length
   * @returns the markup
   */
  static resync(v: Json, t: Json, digits: number): string {
    if (!(v.totp && v.totp.hotp)) {
      return '';
    }
    const field = function (id: string, label: string): string {
      return '<label for="' + id + '">' + t.html(label) + '</label>' +
        '<input type="text" class="code" id="' + id + '" name="' + id +
        '" autocomplete="off" inputmode="numeric" pattern="[0-9]*" ' +
        'maxlength="' + digits + '" placeholder="' + '0'.repeat(digits) +
        '">';
    };
    return '<details class="resync"><summary>' +
      t.html('authn.totp.resyncSummary') + '</summary><p>' +
      t.html('authn.totp.resyncHelp') + '</p>' +
      '<form method="post" action="/authn/totp">' +
      field('resync1', 'authn.totp.resyncFirst') +
      field('resync2', 'authn.totp.resyncSecond') +
      '<div class="row"><button type="submit" id="totp-resync" ' +
      'name="action" value="resync">' + t.html('authn.totp.resyncButton') +
      '</button></div></form></details>';
  }

  /**
   * `/authn/password-factor`: the password after a wallet.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static password(v: Json, ctx: Json): string {
    const t = ctx.t;
    return '<h1>' + t.html('authn.passwordFactor.heading') +
      '</h1><p class="sub">' + t.html('authn.passwordFactor.sub',
                                      { name: String(v.username) }) +
      '</p>' + WebAuthnMfa.error(ctx) +
      '<form method="post" action="/authn/password-factor">' +
      '<label for="password">' + t.html('authn.passwordFactor.password') +
      '</label><input type="password" id="password" name="password" ' +
      'autocomplete="current-password" autofocus>' +
      '<div class="row"><button type="submit" id="password-factor-submit" ' +
      'name="action" value="password">' +
      t.html('authn.passwordFactor.signIn') + '</button></div></form>' +
      WebAuthnMfa.startOver(t) + '<div class="meta"><div>' + t.html('authn.passwordFactor.meta',
        { amr: JSON.stringify(v.amr || []) }) + '</div>' +
      WebAuthnMfa.links(v, t, '') + '</div>';
  }

  /**
   * `/authn/backup-code`: a recovery code in place of the second factor.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static backup(v: Json, ctx: Json): string {
    const t = ctx.t;
    const b = v.backup || {};
    const back = b.back === 'webauthn' ? '/authn/webauthn'
      : (b.back === 'email-code' ? '/authn/email-code'
        : (b.back === 'email-link' ? '/authn/email-link' : '/authn/totp'));
    return '<h1>' + t.html('authn.backupCode.heading') +
      '</h1><p class="sub">' + t.html('authn.backupCode.sub',
        { factor: String(b.factor || 'app'), name: String(v.username) }) +
      '</p>' + WebAuthnMfa.error(ctx) +
      // HOW MANY ARE LEFT, ON THE WAY IN: somebody down to their last code
      // needs to know while they can still do something about it.
      (b.low ? '<div class="warn">' + t.html('authn.backupCode.low', {
                 remaining: b.remaining, total: b.total }) + '</div>' : '') +
      '<form method="post" action="/authn/backup-code">' +
      '<label for="code">' + t.html('authn.backupCode.label') + '</label>' +
      '<input type="text" id="code" name="code" autocomplete="one-time-code" ' +
      'autocapitalize="characters" spellcheck="false" maxlength="64" ' +
      'autofocus placeholder="XXXXX-XXXXX">' +
      '<div class="row"><button type="submit" id="backup-submit" ' +
      'name="action" value="backup-code">' +
      t.html('authn.backupCode.signIn') + '</button></div></form>' +
      WebAuthnMfa.startOver(t) + '<div class="meta"><div>' + t.html('authn.backupCode.once') +
      '</div>' +
      (b.total ? '<div>' + t.html('authn.backupCode.count', {
                   remaining: String(b.remaining),
                   total: String(b.total) }) + '</div>' : '') +
      // BACK TO THE MECHANISM THEY ARE CONFIGURED FOR: arriving here by
      // mistake must not cost a code.
      '<div><a href="' + WebAuthnMfa.href(back, v) + '">' +
      t.html('authn.backupCode.back', { factor: String(b.factor || 'app') }) +
      '</a></div></div>';
  }

  /**
   * `/authn/webauthn`: the passkey step, either way it is used — in place
   * of a password or after one. Any key the person holds may answer either
   * (#1135); the authentication policy (the realm's, and the
   * application's where it overrides) decides which use is open. The ceremony
   * is the runtime's (`#wa-go`).
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static webauthn(v: Json, ctx: Json): string {
    const t = ctx.t;
    const esc = WebAuthnLogin.esc;
    const w = v.webauthn || {};
    const create = w.mode === 'create';
    const choosing = Array.isArray(w.choices) && w.choices.length > 0;
    const href = WebAuthnMfa.href('/authn/webauthn', v);
    // A POST-LOGIN STEP'S REGISTRATION (#1096) is named for what it makes.
    // An upgrade's proof (#1100) is the classical passkey, used once.
    const proving = !create && w.postLogin && w.postLogin.upgrade;
    return '<h1>' + (proving ? t.html('authn.postLogin.proofHeading')
      : create && w.postLogin
      ? t.html('authn.postLogin.passkeyHeading')
      : (create ? t.html('authn.webauthn.headingCreate')
                : t.html('authn.webauthn.headingGet'))) +
      '</h1>' + (proving ? '<p class="sub">' +
        t.html('authn.postLogin.proofSub', {
          name: String(w.postLogin.upgrade.name || '') }) + '</p>' : '') +
      '<p class="sub">' + (v.passwordless
        ? t.html('authn.webauthn.subPasswordless',
                 { name: String(v.username) })
        : t.html('authn.webauthn.subSecond', { name: String(v.username) })) +
      // The step's own refusal in the page's language where it carried
      // its catalog message (#2006, `problemRefusal`).
      '</p>' + WebAuthnMfa.error(ctx, (w.problemRefusal &&
        WebSaid.saidWith(t, w.problemRefusal)) || w.problem) +
      // NO POST-QUANTUM PASSKEY WHERE ONE IS REQUIRED (#946): the panel —
      // what the application requires, and where to add one — under the
      // refusal's own sentence.
      WebAuthnLogin.postQuantumPanel(w.postQuantumHelp, t) +
      // NO KEY THAT CAN EARN phrh (#739): the sentence above is the whole
      // page. A ceremony button would arm a prompt whose answer is refused.
      (w.hardwareRefused ? '' : (choosing
        // THE CHOICE (#534): a link per passkey, which draws this page again
        // for that one.
        ? '<p>' + t.html('authn.webauthn.choose') + '</p><ul id="wa-choices">' +
          w.choices.map(function (one: Json): string {
            return '<li><a href="' + href + '&amp;key=' +
              encodeURIComponent(String(one.id)) + '">' + esc(one.name) +
              '</a></li>';
          }).join('') + '</ul>'
        : (w.chosen
          ? '<p class="sub">' + t.html('authn.webauthn.using',
                                       { name: String(w.chosen.name) }) +
            ' &middot; <a href="' + href + '">' +
            t.html('authn.webauthn.chooseAnother') + '</a></p>'
          : '') +
          '<form method="post" action="/authn/webauthn">' +
          (w.chosen ? '<input type="hidden" name="key" value="' +
                      esc(w.chosen.id) + '">' : '') +
          (create ? WebAuthnMfa.laneChoice(w, t) : '') +
          '<div class="row"><button type="submit" id="wa-go" name="action" ' +
          'value="webauthn">' + (create ? t.html('authn.webauthn.create')
                                        : t.html('authn.webauthn.use')) +
          '</button></div>' +
          (create ? WebAuthnMfa.fallback(w.fallback, t) : '') +
          '</form>')) +
      WebAuthnMfa.startOver(t) +
      // THE TECHNICAL LINES FOLDED (#470): a person signing in reads the
      // heading, the button and the ways out; somebody debugging opens it.
      '<details class="meta"><summary>' + t.html('authn.webauthn.details') +
      '</summary><div>' + (w.widened
        ? t.html('authn.webauthn.rpIdWidened', { rpId: String(w.rpId) })
        : t.html('authn.webauthn.rpId', { rpId: String(w.rpId) })) +
      '</div><div>challenge: <code>' + esc(w.challenge) + '</code></div>' +
      '<div>' + esc((create
        ? 'attestation ' + w.attestation + ', algorithms ' +
          (w.algorithms || []).join('/') + ', ' : '') +
        'user verification ' + w.userVerification) + ' ' +
      (w.userVerification === 'required'
        ? t.html('authn.webauthn.uvChecked')
        : t.html('authn.webauthn.uvRequested')) +
      esc(create && w.residentKey !== 'discouraged'
        ? ', resident key ' + w.residentKey : '') +
      (create && w.attachment && w.attachment !== 'any'
        ? ', ' + t.html('authn.webauthn.attachmentOnly',
                        { attachment: String(w.attachment) }) : '') +
      '</div><div>' + (create ? t.html('authn.webauthn.modeCreate')
                              : t.html('authn.webauthn.modeGet')) +
      '</div><div>' + (v.passwordless
        ? t.html('authn.webauthn.amrPasswordless',
                 { name: String(v.username) })
        : t.html('authn.webauthn.amrSecond', { name: String(v.username) })) +
      '</div></details><div class="links">' +
      WebAuthnMfa.links(v, t, 'authn.webauthn.backup') + '</div>';
  }

  // WHEN THE DEVICE CANNOT MAKE THE POST-QUANTUM PASSKEY ASKED FOR (#944):
  // the guidance, drawn HIDDEN inside the ceremony's form, and shown by the
  // runtime (`common/web_webauthn.ts`'s `offerFallback()`) only after a
  // registration fails with an error it is for. Where the server says the
  // realm allows the classical retry, a second button of the same form —
  // `action` `webauthn-classical`, which the API is asked again about;
  // where it does not, the sentence that this device cannot make the
  // passkey this service requires. Nothing is drawn for a ceremony that
  // asks for no ML-DSA, or that is the retry already.
  /**
   * The hidden guidance of a registration that may fail on ML-DSA, or ''.
   *
   * @param f - the step's `fallback` facts
   * @param t - the translator
   * @returns the markup
   */
  static fallback(f: Json, t: Json): string {
    if (!f || f.asksPostQuantum !== true || f.retrying === true) {
      return '';
    }
    const allowed = f.classical === true;
    return '<div class="warn" id="wa-fallback" hidden>' +
      '<p id="wa-fallback-unsupported" hidden>' +
      (allowed ? t.html('authn.webauthn.unsupported')
               : t.html('authn.webauthn.cannotMake')) + '</p>' +
      '<p id="wa-fallback-uncertain" hidden>' +
      (allowed ? t.html('authn.webauthn.maybeUnsupported')
               : t.html('authn.webauthn.maybeCannotMake')) + '</p>' +
      '<p id="wa-fallback-hybrid" hidden>' + t.html('authn.webauthn.hybrid') +
      '</p>' +
      (allowed
        ? '<div class="row"><button type="submit" class="secondary" ' +
          'id="wa-retry-classical" name="action" ' +
          'value="webauthn-classical">' +
          t.html('authn.webauthn.retryClassical') + '</button></div>' +
          '<p class="sub">' + t.html('authn.webauthn.retryClassicalWhat') +
          '</p>'
        : '') + '</div>';
  }

  // WHICH LANE (#643): a classical passkey or a post-quantum one, asked only
  // where the realm offers both (`webauthn.pqcAlongsideClassical`) and only
  // of a registration. Radios inside the ceremony's form, so the button that
  // runs the ceremony sends the choice; nothing is drawn with one lane, and
  // the request is then exactly what it was.
  /**
   * The lane choice of a registration, or ''.
   *
   * @param w - the step's passkey facts
   * @param t - the translator
   * @returns the radios, or ''
   */
  static laneChoice(w: Json, t: Json): string {
    const lanes: string[] = Array.isArray(w.lanes) ? w.lanes : [];
    if (lanes.length < 2) {
      return '';
    }
    // The person's own lane is `primary` since #2444 (the catalog keys keep
    // their old names); `classical` is what a server before it sent.
    const own = [t.html('authn.webauthn.laneClassical'),
                 t.html('authn.webauthn.laneClassicalWhat')];
    const rows: Json = {
      primary: own,
      classical: own,
      pqc: [t.html('authn.webauthn.lanePqc'),
            t.html('authn.webauthn.lanePqcWhat')]
    };
    const chosen = String(w.lane || 'primary');
    return '<fieldset id="wa-lanes"><legend>' +
      t.html('authn.webauthn.laneWhich') + '</legend>' +
      lanes.map(function (lane: string): string {
        return '<label><input type="radio" name="lane" value="' +
          WebAuthnLogin.esc(lane) + '"' + (lane === chosen ? ' checked' : '') +
          '> ' + rows[lane][0] + ' <span class="sub">' + rows[lane][1] +
          '</span></label>';
      }).join('<br>') + '</fieldset>';
  }

  /**
   * `/authn/mfa-setup`: the choice, or an authenticator app's secret and
   * the code that confirms it.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static setup(v: Json, ctx: Json): string {
    const t = ctx.t;
    const s = v.setup || {};
    const name = String(v.username);
    const button = function (action: string, label: string): string {
      return '<form method="post" action="/authn/mfa-setup">' +
        '<div class="row"><button type="submit" id="mfa-setup-' + action +
        '" name="action" value="' + action + '">' + label +
        '</button></div></form>';
    };
    if (s.state === 'totp' && s.totp) {
      const k = s.totp;
      return '<h1>' + t.html('authn.mfaSetup.scanHeading') +
        '</h1><p class="sub">' + t.html('authn.mfaSetup.scanSub',
                                        { name: name }) + '</p>' +
        WebAuthnMfa.error(ctx) +
        '<div class="qr">' + WebQr.svg(String(k.uri), { pixels: 220,
          id: 'mfa-setup-qr', label: t.text('authn.mfaSetup.qrAlt') }) +
        '</div><p>' + t.html('authn.mfaSetup.typeIt', {
          secret: String(k.secret), algorithm: String(k.algorithm),
          digits: k.digits, period: k.period }) + '</p>' +
        '<form method="post" action="/authn/mfa-setup">' +
        '<label for="code">' + t.html('authn.mfaSetup.codeLabel',
                                      { digits: k.digits }) +
        '</label><input type="text" class="code" id="code" name="code" ' +
        'autocomplete="one-time-code" inputmode="numeric" maxlength="' +
        Number(k.digits) + '" autofocus>' +
        '<div class="row"><button type="submit" id="mfa-setup-confirm" ' +
        'name="action" value="confirm-totp">' +
        t.html('authn.mfaSetup.finish') + '</button></div></form>' +
        WebAuthnMfa.startOver(t);
    }
    const offered = s.offered || {};
    return '<h1>' + t.html('authn.mfaSetup.heading') + '</h1><p class="sub">' +
      (s.recovery ? t.html('authn.mfaSetup.subRecovery', { name: name })
        : s.proved ? t.html('authn.mfaSetup.subProved', { name: name })
        : (s.optional ? t.html('authn.mfaSetup.subOptional', { name: name })
                      : t.html('authn.mfaSetup.subRequired', { name: name }))) +
      '</p>' + WebAuthnMfa.error(ctx) +
      (offered.totp
        ? '<h2>' + t.html('authn.mfaSetup.totpHeading') + '</h2><p>' +
          t.html('authn.mfaSetup.totpText') + '</p>' +
          button('totp', t.html('authn.mfaSetup.totpButton')) : '') +
      (offered.webauthn
        ? '<h2>' + t.html('authn.mfaSetup.passkeyHeading') + '</h2><p>' +
          t.html('authn.mfaSetup.passkeyText') + '</p>' +
          button('webauthn', t.html('authn.mfaSetup.passkeyButton')) : '') +
      (s.optional
        ? '<h2>' + t.html('authn.mfaSetup.ignoreHeading') + '</h2><p>' +
          t.html('authn.mfaSetup.ignoreText') + '</p>' +
          button('ignore', t.html('authn.mfaSetup.ignoreButton')) : '') +
      WebAuthnMfa.startOver(t) + '<div class="meta">' + t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * `/authn/roles` (#1072): the dynamic roles this sign-in may choose, each
   * a checkbox with the label and description its role gives; Continue
   * sends the ticked ones. What a role is for is the administrator's
   * description; the page never names a policy or why a role is offered.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static roles(v: Json, ctx: Json): string {
    const t = ctx.t;
    const r = v.roles || {};
    const esc = WebAuthnLogin.esc;
    const offered: Json[] = r.offered || [];
    const boxes = offered.map(function (one: Json, at: number): string {
      return '<label class="chk"><input type="checkbox" name="roles" ' +
        'id="role-' + at + '" value="' + esc(one.name) + '"> ' +
        esc(one.label) +
        (one.required ? ' <strong>' + t.html('authn.roles.requiredTag') +
                        '</strong>' : '') +
        (one.description ? ' <span class="sub">' + esc(one.description) +
                           '</span>' : '') +
        (one.exclusiveGroup ? ' <span class="sub">' +
          t.html('authn.roles.exclusive') + '</span>' : '') + '</label>';
    }).join('');
    return '<h1>' + t.html('authn.roles.heading') + '</h1>' +
      '<p class="sub">' + t.html('authn.roles.sub',
                                 { name: String(v.username || '') }) +
      '</p>' + WebAuthnMfa.error(ctx) +
      (r.required ? '<p><strong>' + t.html('authn.roles.required') +
                    '</strong></p>' : '') +
      '<form method="post" action="/authn/roles">' + boxes +
      '<div class="row"><button type="submit" id="roles-choose" ' +
      'name="action" value="choose">' + t.html('authn.roles.continue') +
      '</button></div></form>' +
      WebAuthnMfa.startOver(t) + '<div class="meta">' +
      t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * `/authn/terms` (#1395): new terms, a new privacy notice or both to
   * accept before the session starts. Each names its version and, where
   * the realm publishes one, links to it; Accept records them and Decline
   * starts no session.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static terms(v: Json, ctx: Json): string {
    const t = ctx.t;
    const asked = v.terms || {};
    const esc = WebAuthnLogin.esc;
    const doc = function (one: Json, key: string, id: string): string {
      if (!one) {
        return '';
      }
      const url = String(one.url || '');
      const safe = /^https?:\/\//i.test(url);
      return '<li id="terms-' + id + '">' +
        t.html(key, { version: String(one.version || '') }) +
        (safe ? ' <a href="' + esc(url) + '" target="_blank" ' +
                'rel="noopener noreferrer">' + t.html('authn.terms.read') +
                '</a>' : '') + '</li>';
    };
    return '<h1>' + t.html('authn.terms.heading') + '</h1>' +
      '<p class="sub">' + t.html('authn.terms.sub',
                                 { name: String(v.username || '') }) +
      '</p>' + WebAuthnMfa.error(ctx) +
      '<ul>' + doc(asked.terms, 'authn.terms.termsVersion', 'terms') +
      doc(asked.privacy, 'authn.terms.privacyVersion', 'privacy') + '</ul>' +
      '<p>' + t.html('authn.terms.declineNote') + '</p>' +
      '<form method="post" action="/authn/terms">' +
      '<div class="row"><button type="submit" id="terms-accept" ' +
      'name="action" value="accept">' + t.html('authn.terms.accept') +
      '</button> <button type="submit" id="terms-decline" class="secondary" ' +
      'name="action" value="decline">' + t.html('authn.terms.decline') +
      '</button></div></form>' +
      WebAuthnMfa.startOver(t) + '<div class="meta">' +
      t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * `/authn/post-login` (#1096): what the realm asks after signing in —
   * today, a post-quantum passkey (no role since #1135) — with Register,
   * and Skip where the allotted time has not passed.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static postLogin(v: Json, ctx: Json): string {
    const t = ctx.t;
    const p = v.postLogin || {};
    // THE MAIL-ENCRYPTION ACTIVITY (#2009 P2) has a page of its own.
    if (p.activity === 'pqc-mail-encryption') {
      return WebAuthnMfa.postLoginMail(v, ctx);
    }
    // THE PIV RE-ISSUE (#2009 P3) has a page of its own.
    if (p.activity === 'piv-reissue') {
      return WebAuthnMfa.postLoginPiv(v, ctx);
    }
    const name = String(v.username);
    const button = function (action: string, label: string,
                             secondary: boolean): string {
      return '<form method="post" action="/authn/post-login">' +
        '<div class="row"><button type="submit" id="post-login-' + action +
        '"' + (secondary ? ' class="secondary"' : '') + ' name="action" ' +
        'value="' + action + '">' + label + '</button></div></form>';
    };
    // An upgrade REPLACES the classical passkey (#1100), so its sentence is
    // not the one that says the old passkey keeps working.
    // ONE SENTENCE PER REASON (#1135): until then each had a primary and an
    // mfa form, the passkey asked for in the role the person's keys held.
    // A key has no role now, so the page says what it asks for and not how
    // the key will be used, which is the realm's to decide at each sign-in.
    const why = p.reason === 'none' ? 'authn.postLogin.subNone'
      // An ML-DSA passkey whose attestation falls short (#1102).
      : p.reason === 'attestation' ? 'authn.postLogin.subAttestation'
      : (p.method === 'upgrade' ? 'authn.postLogin.subUpgrade'
                                : 'authn.postLogin.subClassical');
    const how = p.method === 'upgrade' ? 'authn.postLogin.methodUpgrade'
      : (p.separate ? 'authn.postLogin.methodSeparate' : '');
    const until = String(p.deadline || '').slice(0, 10);
    return '<h1>' + t.html('authn.postLogin.heading') + '</h1>' +
      '<p class="sub">' + t.html(why, { name: name }) + '</p>' +
      WebAuthnMfa.error(ctx) +
      // THE LAST CEREMONY DID NOT COMPLETE (#1105): what happened, and what
      // to do — another authenticator, an administrator, or Skip.
      (p.failed
        ? '<div class="warn" id="post-login-failed"><p>' +
          t.html('authn.postLogin.failed', { error: String(p.failed) }) +
          '</p><p>' + t.html('authn.postLogin.failedHelp') + '</p>' +
          (p.canSkip ? '<p>' + t.html('authn.postLogin.failedSkip') +
                       '</p>' : '') + '</div>'
        : '') +
      (how ? '<p>' + t.html(how) + '</p>' : '') +
      '<p>' + t.html('authn.postLogin.device') + '</p>' +
      (p.required ? '<p><strong>' + t.html('authn.postLogin.required') +
                    '</strong></p>'
        : (until ? '<p>' + t.html('authn.postLogin.until',
                                  { date: until }) + '</p>' : '')) +
      button('register', t.html('authn.postLogin.registerButton'), false) +
      (p.canSkip
        ? button('skip', t.html('authn.postLogin.skipButton',
                                { days: Number(p.snoozeDays) || 1 }), true)
        : '') +
      WebAuthnMfa.startOver(t) + '<div class="meta">' +
      t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * `/authn/post-login` for the mail-encryption activity (#2009 P2): why
   * the person is asked, then each kind of key the step offers — an RFC
   * 9980 OpenPGP key (a challenge to sign, then the key and the signed
   * text) and an uploaded ML-KEM S/MIME certificate — and Skip where it is
   * allowed. What is said about the card is design U2's: recording that
   * an OpenPGP signature was made on a card has no draft, so nothing is
   * called hardware-bound.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static postLoginMail(v: Json, ctx: Json): string {
    const t = ctx.t;
    const p = v.postLogin || {};
    const m = p.mail || {};
    const esc = WebAuthnLogin.esc;
    const name = String(v.username);
    const offers: string[] = [].concat(m.offers || []).map(String);
    const current = m.current || {};
    const why = p.reason === 'none' ? 'authn.postLogin.mailSubNone'
      : (p.reason === 'smime-classical' ? 'authn.postLogin.mailSubSmime'
                                        : 'authn.postLogin.mailSubOpenpgp');
    const until = String(p.deadline || '').slice(0, 10);
    const openpgp = offers.indexOf('openpgp') < 0 ? ''
      : '<h2>' + t.html('authn.postLogin.mailOpenpgpHeading') + '</h2>' +
        '<p>' + t.html('authn.postLogin.mailOpenpgpHow') + '</p>' +
        '<p>' + t.html('authn.postLogin.mailOpenpgpCard') + '</p>' +
        (current.kind === 'openpgp' && Number(m.keepClassicalDays) > 0
          ? '<p>' + t.html('authn.postLogin.mailKeep',
                           { days: Number(m.keepClassicalDays) }) + '</p>'
          : '') +
        (m.challenge
          ? '<p>' + t.html('authn.postLogin.mailChallenge',
                           { date: String(m.challenge.expiresAt || '')
                             .slice(0, 16).replace('T', ' ') }) + '</p>' +
            '<pre id="post-login-challenge">' + esc(m.challenge.text) +
            '</pre>' +
            '<form method="post" action="/authn/post-login">' +
            '<div class="row"><label for="post-login-public-key">' +
            t.html('authn.postLogin.mailPublicKey') + '</label>' +
            '<textarea id="post-login-public-key" name="publicKey" ' +
            'rows="8" cols="64"></textarea></div>' +
            '<div class="row"><label for="post-login-signed">' +
            t.html('authn.postLogin.mailSigned') + '</label>' +
            '<textarea id="post-login-signed" name="signed" rows="8" ' +
            'cols="64"></textarea></div>' +
            '<div class="row"><button type="submit" ' +
            'id="post-login-openpgp-register" name="action" ' +
            'value="openpgp-register">' +
            t.html('authn.postLogin.mailRegisterButton') +
            '</button></div></form>'
          : '<form method="post" action="/authn/post-login">' +
            '<div class="row"><button type="submit" ' +
            'id="post-login-openpgp-challenge" name="action" ' +
            'value="openpgp-challenge">' +
            t.html('authn.postLogin.mailChallengeButton') +
            '</button></div></form>');
    const smime = offers.indexOf('smime') < 0 ? ''
      : '<h2>' + t.html('authn.postLogin.mailSmimeHeading') + '</h2>' +
        '<p>' + t.html('authn.postLogin.mailSmimeHow') + '</p>' +
        '<form method="post" action="/authn/post-login">' +
        '<div class="row"><label for="post-login-certificate">' +
        t.html('authn.postLogin.mailCertificate') + '</label>' +
        '<textarea id="post-login-certificate" name="certificate" ' +
        'rows="8" cols="64"></textarea></div>' +
        '<div class="row"><button type="submit" ' +
        'id="post-login-smime-register" name="action" ' +
        'value="smime-register">' +
        t.html('authn.postLogin.mailSmimeButton') + '</button></div></form>';
    return '<h1>' + t.html('authn.postLogin.mailHeading') + '</h1>' +
      '<p class="sub">' + t.html(why, { name: name,
        algorithm: String(current.algorithm || '') }) + '</p>' +
      WebAuthnMfa.error(ctx) +
      (p.required ? '<p><strong>' + t.html('authn.postLogin.required') +
                    '</strong></p>'
        : (until ? '<p>' + t.html('authn.postLogin.until',
                                  { date: until }) + '</p>' : '')) +
      openpgp + smime +
      (p.canSkip
        ? '<form method="post" action="/authn/post-login"><div class="row">' +
          '<button type="submit" id="post-login-skip" class="secondary" ' +
          'name="action" value="skip">' +
          t.html('authn.postLogin.skipButton',
                 { days: Number(p.snoozeDays) || 1 }) +
          '</button></div></form>'
        : '') +
      WebAuthnMfa.startOver(t) + '<div class="meta">' +
      t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * `/authn/post-login` for the PIV re-issue (#2009 P3): why the person is
   * asked, then each due slot — its certificate and the reason, the
   * `ykman` commands that make the request and the attestations, and a form
   * for the three PEM texts — or, once issued, the new certificate and the
   * command that writes it to the card. Continue once every slot has one;
   * Skip where it is allowed.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the body
   */
  static postLoginPiv(v: Json, ctx: Json): string {
    const t = ctx.t;
    const p = v.postLogin || {};
    const piv = p.piv || {};
    const esc = WebAuthnLogin.esc;
    const name = String(v.username);
    const issued: Json[] = [].concat(piv.issued || []);
    const until = String(p.deadline || '').slice(0, 10);
    const slots = [].concat(piv.slots || []).map(function (one: Json) {
      const slot = String(one.slot || '');
      const done = issued.filter(function (i: Json) {
        return i.slot === slot;
      })[0];
      const head = '<h2>' + t.html('authn.postLogin.pivSlotHeading',
        { slot: slot, profile: String(one.profile || '') }) + '</h2>' +
        '<p>' + t.html(one.reason === 'classical-issuer'
          ? 'authn.postLogin.pivReasonClassical'
          : 'authn.postLogin.pivReasonExpiring',
          { serial: String(one.serialHex || ''),
            date: String(one.notAfter || '').slice(0, 10) }) + '</p>';
      if (done) {
        return head + '<p id="post-login-piv-issued-' + esc(slot) + '">' +
          t.html('authn.postLogin.pivIssued',
                 { serial: String(done.serialHex || '') }) + '</p>' +
          '<pre id="post-login-piv-certificate-' + esc(slot) + '">' +
          esc(done.certificatePem) + '</pre>' +
          '<p>' + t.html('authn.postLogin.pivImport') + '</p>' +
          '<pre>' + esc(done.command) + '</pre>';
      }
      return head + '<p>' + t.html('authn.postLogin.pivHow') + '</p>' +
        '<pre>ykman piv keys generate ' + esc(slot) + ' public.pem\n' +
        'ykman piv certificates request ' + esc(slot) +
        ' public.pem request.csr\nykman piv keys attest ' + esc(slot) +
        ' attestation.pem\nykman piv certificates export f9 f9.pem</pre>' +
        '<form method="post" action="/authn/post-login">' +
        '<input type="hidden" name="slot" value="' + esc(slot) + '">' +
        '<div class="row"><label for="post-login-piv-csr-' + esc(slot) +
        '">' + t.html('authn.postLogin.pivCsr') + '</label>' +
        '<textarea id="post-login-piv-csr-' + esc(slot) + '" name="csr" ' +
        'rows="6" cols="64"></textarea></div>' +
        '<div class="row"><label for="post-login-piv-slot-' + esc(slot) +
        '">' + t.html('authn.postLogin.pivSlotPem') + '</label>' +
        '<textarea id="post-login-piv-slot-' + esc(slot) + '" ' +
        'name="slotPem" rows="6" cols="64"></textarea></div>' +
        '<div class="row"><label for="post-login-piv-f9-' + esc(slot) +
        '">' + t.html('authn.postLogin.pivF9') + '</label>' +
        '<textarea id="post-login-piv-f9-' + esc(slot) + '" ' +
        'name="attestationPem" rows="6" cols="64"></textarea></div>' +
        '<div class="row"><button type="submit" id="post-login-piv-enrol-' +
        esc(slot) + '" name="action" value="piv-enrol">' +
        t.html('authn.postLogin.pivEnrolButton') + '</button></div></form>';
    }).join('');
    const allDone = [].concat(piv.slots || []).every(function (one: Json) {
      return issued.some(function (i: Json) {
        return i.slot === one.slot;
      });
    });
    return '<h1>' + t.html('authn.postLogin.pivHeading') + '</h1>' +
      '<p class="sub">' + t.html('authn.postLogin.pivSub', { name: name }) +
      '</p>' + WebAuthnMfa.error(ctx) +
      '<p>' + t.html('authn.postLogin.pivSuperseded') + '</p>' +
      (p.required ? '<p><strong>' + t.html('authn.postLogin.required') +
                    '</strong></p>'
        : (until ? '<p>' + t.html('authn.postLogin.until',
                                  { date: until }) + '</p>' : '')) +
      slots +
      (allDone
        ? '<form method="post" action="/authn/post-login"><div class="row">' +
          '<button type="submit" id="post-login-piv-continue" ' +
          'name="action" value="piv-continue">' +
          t.html('authn.postLogin.pivContinueButton') +
          '</button></div></form>'
        : '') +
      (p.canSkip
        ? '<form method="post" action="/authn/post-login"><div class="row">' +
          '<button type="submit" id="post-login-skip" class="secondary" ' +
          'name="action" value="skip">' +
          t.html('authn.postLogin.skipButton',
                 { days: Number(p.snoozeDays) || 1 }) +
          '</button></div></form>'
        : '') +
      WebAuthnMfa.startOver(t) + '<div class="meta">' +
      t.html('authn.mfaSetup.meta') + '</div>';
  }

  /**
   * The document's title for a step's page.
   *
   * @param v - the view
   * @param ctx - the context
   * @returns the title, as text
   */
  static title(v: Json, ctx: Json): string {
    const t = ctx.t;
    const page = String((v && v.page) || '');
    if (page === 'post-login') {
      return t.text('authn.postLogin.title');
    }
    if (page === 'terms') {
      return t.text('authn.terms.title');
    }
    if (page === 'setup') {
      return t.text('authn.mfaSetup.titleSuffix', {
        title: v.setup && v.setup.state === 'totp'
          ? t.text('authn.mfaSetup.totpTitle')
          : t.text('authn.mfaSetup.title') });
    }
    return t.text(page === 'webauthn' ? 'authn.webauthn.title'
      : (page === 'backup-code' ? 'authn.backupCode.title'
        : (page === 'password' ? 'authn.passwordFactor.title'
                               : 'authn.totp.title')));
  }
}

export = WebAuthnMfa;
