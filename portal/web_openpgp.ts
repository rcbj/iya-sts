// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_openpgp.ts
//
// ---------------------------------------------------------------------------
// THE CARDS THAT WERE `/portal/openpgp` (#1955 P6), drawn as the OpenPGP
// and S/MIME tab of Tokens and keys (#2053). #2308 took the page out of
// the column: the tab is the same body. `render()` is that body, from
// `GET /account-api/openpgp` (`account_openpgp.ts`): the person's OpenPGP
// key and how to register one — ask for a challenge, sign it with
// `gpg --clearsign` (on a YubiKey's OpenPGP card the card signs), paste it
// with the public key — its publication in the Web Key Directory, their
// S/MIME certificate, and how their mail is encrypted. Every form still
// posts to `POST /portal/openpgp` (the account API's `actOnOpenPgp`) with
// its `action`. A bookmark of the old address opens that tab.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import TokensPages = require('./web_tokens');

type Json = any;

const PATH = kit.BASE + '/openpgp';

/**
 * The OpenPGP and S/MIME cards. A static utility class.
 * `/portal/openpgp` is their form target (#2308).
 */
class OpenPgpPages {
  /**
   * A form posting one act, its fields and its button.
   *
   * @param action - the act
   * @param fields - the HTML of its fields
   * @param button - the button's HTML label
   * @param danger - whether the button is a destructive one
   * @returns the HTML
   */
  static form(action: string, fields: string, button: string,
              danger?: boolean): string {
    return '<form method="post" action="' + PATH + '">' +
      '<input type="hidden" name="action" value="' + kit.esc(action) + '">' +
      fields + '<button' + (danger ? ' class="danger"' : '') +
      ' type="submit">' + button + '</button></form>';
  }

  /**
   * The key card: the registered key, or that there is none.
   *
   * @param v - the view
   * @param t - the translator
   * @param enrol - whether an attestation may be added; omitted draws it
   * @returns the HTML
   */
  static keyCard(v: Json, t: Json, enrol?: boolean): string {
    const k = v.key;
    if (!k) {
      return '<div class="card"><h2>' + t.html('portalOpenpgp.key.heading') +
        '</h2><p id="openpgp-none">' + t.html('portalOpenpgp.key.none') +
        '</p></div>';
    }
    return '<div class="card"><h2>' + t.html('portalOpenpgp.key.heading') +
      '</h2><table>' +
      '<tr><th>' + t.html('portalOpenpgp.key.fingerprint') + '</th><td>' +
      '<code id="openpgp-fingerprint">' + kit.esc(k.fingerprint) +
      '</code></td></tr>' +
      '<tr><th>' + t.html('portalOpenpgp.key.version') + '</th><td>v' +
      kit.esc(k.version) + '</td></tr>' +
      '<tr><th>' + t.html('portalOpenpgp.key.algorithm') + '</th><td>' +
      kit.esc(k.algorithm) + (k.encryption ? ' / ' + kit.esc(k.encryption)
                                           : '') + '</td></tr>' +
      '<tr><th>' + t.html('portalOpenpgp.key.userIds') + '</th><td>' +
      (k.userIds || []).map(kit.esc).join('<br>') + '</td></tr>' +
      '<tr><th>' + t.html('portalOpenpgp.key.registered') + '</th><td>' +
      (k.registeredAt ? t.date(k.registeredAt) : '—') + '</td></tr>' +
      '<tr><th>' + t.html('portalOpenpgp.key.expires') + '</th><td>' +
      (k.expiresAt ? t.date(k.expiresAt)
                   : t.html('portalOpenpgp.key.never')) + '</td></tr>' +
      '</table>' + OpenPgpPages.aeadNote(k, t) + 
      OpenPgpPages.deviceNote(k, t) + OpenPgpPages.form('remove', '',
        t.html('portalOpenpgp.key.remove'), true) +
      (enrol === false || (k.attested && k.attested.whole) ? ''
        : '<details class="piv-howto" id="openpgp-attest"><summary>' +
          t.html('portalOpenpgp.attest.submit') + '</summary>' +
          OpenPgpPages.attestHowTo(t) +
          OpenPgpPages.form('attest',
            OpenPgpPages.attestField('openpgp-attest-box', t),
            t.html('portalOpenpgp.attest.submit')) + '</details>') +
      '</div>';
  }

  /**
   * Which device holds the key, as its attestation said (#3148), or that
   * nothing did.
   *
   * @param k - the view's key
   * @param t - the translator
   * @returns the HTML
   */
  static deviceNote(k: Json, t: Json): string {
    const a = k.attested;
    return '<p class="note" id="openpgp-device">' + (!a
      ? t.html('portalOpenpgp.key.notHardware')
      : t.html(a.whole ? 'portalOpenpgp.key.attested'
                       : 'portalOpenpgp.key.attestedPart',
               { serial: a.serial, missing: (a.missing || []).join(', ') })) +
      '</p>';
  }

  /**
   * How to get the attestation, with the device tool's own commands.
   *
   * @param t - the translator
   * @returns the HTML
   */
  static attestHowTo(t: Json): string {
    return '<p>' + t.html('portalOpenpgp.attest.intro') + '</p>' +
      '<details class="piv-howto"><summary>' +
      t.html('portalOpenpgp.attest.howTo') + '</summary><pre>' +
      'ykman openpgp keys attest sig sig.pem\n' +
      'ykman openpgp keys attest dec dec.pem\n' +
      'ykman openpgp certificates export att att.pem</pre></details>';
  }

  /**
   * The box the attestation certificates go in.
   *
   * @param box - the box's id
   * @param t - the translator
   * @returns the HTML
   */
  static attestField(box: string, t: Json): string {
    return TokensPages.pemField(box, 'attestation', 'certificates',
                                t.html('portalOpenpgp.attest.field'), t,
                                { rows: 6 });
  }

  /**
   * THE KEY THAT GETS NO AEAD (ASVS 5.0.0 11.3.5): a note under the key
   * when the answer's `aead` is false — mail to it is a SEIPD version 1
   * message, because the key does not advertise version 2. Nothing for a
   * key that does, nor for an answer without the member.
   *
   * @param k - the view's key
   * @param t - the translator
   * @returns the HTML, or ''
   */
  static aeadNote(k: Json, t: Json): string {
    if (!k || k.aead !== false) {
      return '';
    }
    return '<p class="note" id="openpgp-not-aead">' +
      t.html('portalOpenpgp.key.notAead') + '</p>';
  }

  /**
   * Whether a new OpenPGP key may be registered. Absent offers draw the
   * forms. A web_ module logs nothing.
   *
   * @param ctx - the render context
   * @returns whether to draw the enrolment forms
   */
  static enrolOn(ctx: Json): boolean {
    const cards = ctx && ctx.me && ctx.me.offers && ctx.me.offers.cards;
    if (!cards) {
      return true;
    }
    return cards.openpgpEnrol !== false;
  }

  /**
   * The registration card: ask for a challenge, then sign and paste it.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the HTML
   */
  static registerCard(v: Json, t: Json): string {
    const c = v.challenge;
    const head = '<div class="card"><h2>' + t.html(v.key
      ? 'portalOpenpgp.register.replaceHeading'
      : 'portalOpenpgp.register.heading') + '</h2><p class="sub">' +
      t.html('portalOpenpgp.register.intro', { mail: v.mail || '—' }) +
      '</p>';
    if (!c) {
      return head + OpenPgpPages.form('challenge', '',
        t.html('portalOpenpgp.register.ask')) + '</div>';
    }
    return head + '<p>' + t.html('portalOpenpgp.register.step1',
                                 { at: t.date(c.expiresAt) }) + '</p>' +
      '<pre id="openpgp-challenge">' + kit.esc(c.text) + '</pre>' +
      '<details class="piv-howto"><summary>' +
      t.html('portalOpenpgp.register.howTo') + '</summary><p>' +
      t.html('portalOpenpgp.register.step2') + '</p>' +
      '<pre>gpg --clearsign &gt; signed.txt\ngpg --armor --export ' +
      kit.esc(v.mail || '<you@example.org>') + '</pre></details>' +
      OpenPgpPages.form('register',
        TokensPages.pemField('openpgp-key', 'publicKey', 'openpgp-public',
                             t.html('portalOpenpgp.register.key'), t,
                             { rows: 8 }) +
        TokensPages.pemField('openpgp-signed', 'signed', 'openpgp-signed',
                             t.html('portalOpenpgp.register.signed'), t,
                             { rows: 8 }) + OpenPgpPages.attestHowTo(t) +
        OpenPgpPages.attestField('openpgp-attestation', t),
        t.html('portalOpenpgp.register.submit')) +
      OpenPgpPages.form('challenge', '',
                        t.html('portalOpenpgp.register.again')) + '</div>';
  }

  /**
   * The Web Key Directory card.
   *
   * @param v - the view
   * @param t - the translator
   * @param enrol - whether a new opt-in may be started; omitted draws it
   * @returns the HTML
   */
  static wkdCard(v: Json, t: Json, enrol?: boolean): string {
    const w = v.wkd || {};
    let body = '';
    if (!w.enabled) {
      body = '<p>' + t.html('portalOpenpgp.wkd.off') + '</p>';
    } else if (!w.domainServed) {
      body = '<p>' + t.html('portalOpenpgp.wkd.otherDomain') + '</p>';
    } else if (!v.key) {
      body = '<p>' + t.html('portalOpenpgp.wkd.noKey') + '</p>';
    } else if (w.optedIn) {
      body = '<p>' + t.html('portalOpenpgp.wkd.published') + '</p>' +
        (w.url ? '<p><code id="openpgp-wkd-url">' + kit.esc(w.url) +
                 '</code></p>' : '') +
        (enrol === false ? '' : OpenPgpPages.form('withdraw', '',
                          t.html('portalOpenpgp.wkd.withdraw')));
    } else {
      body = '<p>' + t.html('portalOpenpgp.wkd.notPublished') + '</p>' +
        (enrol === false ? '' : OpenPgpPages.form('publish', '',
          t.html('portalOpenpgp.wkd.publish')));
    }
    return '<div class="card"><h2>' + t.html('portalOpenpgp.wkd.heading') +
      '</h2><p class="sub">' + t.html('portalOpenpgp.wkd.intro') + '</p>' +
      body + '</div>';
  }

  /**
   * The mail encryption card, with the S/MIME certificate.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the HTML
   */
  static mailCard(v: Json, t: Json): string {
    const m = v.mailEncryption || {};
    const choices = [
      { id: 'none', usable: true, label: 'portalOpenpgp.mail.none' },
      { id: 'openpgp', usable: !!m.openpgpUsable,
        label: 'portalOpenpgp.mail.openpgp' },
      { id: 'smime', usable: !!m.smimeUsable,
        label: 'portalOpenpgp.mail.smime' }
    ];
    const radios = choices.map(function (c: Json): string {
      return '<label><input type="radio" name="choice" value="' + c.id +
        '"' + (m.choice === c.id ? ' checked' : '') +
        (c.usable || m.choice === c.id ? '' : ' disabled') + '> ' +
        t.html(c.label) + '</label><br>';
    }).join('');
    const cert = m.smimeCertificate;
    const held = cert
      ? '<table class="smimecerts" id="openpgp-smime"><tr><th>' +
        t.html('portalTokens.escrow.subject') + '</th><th class="serial">' +
        t.html('portalTokens.col.serial') + '</th></tr><tr><td>' +
        '<a href="#tk-openpgp" class="piv-cert-open" data-cert-href="' +
        '/account-api/openpgp/certificate">' + kit.esc(cert.subject) +
        '</a></td><td class="serial"><code>' + kit.esc(cert.serial) +
        '</code></td></tr></table>' +
        (cert.pem
          ? '<p><a class="btn" id="openpgp-smime-download" ' +
            'download="smime.pem" href="data:application/x-pem-file;' +
            'charset=utf-8,' + kit.esc(encodeURIComponent(String(cert.pem))) +
            '">' + t.html('portalOpenpgp.smime.save') + '</a></p>' : '') +
        OpenPgpPages.form('smime', '<input type="hidden" ' +
          'name="certificate" value="">',
          t.html('portalOpenpgp.smime.remove'), true)
      : '<p id="openpgp-smime">' + (m.smimeProblem
          ? t.html('portalOpenpgp.smime.unusable')
          : t.html('portalOpenpgp.smime.none')) + '</p>';
    return '<div class="card"><h2>' + t.html('portalOpenpgp.mail.heading') +
      '</h2><p class="sub">' + t.html('portalOpenpgp.mail.intro') + '</p>' +
      OpenPgpPages.form('mail-encryption', radios,
                        t.html('portalOpenpgp.mail.save')) +
      '<h3>' + t.html('portalOpenpgp.smime.heading') + '</h3>' + held +
      OpenPgpPages.form('smime',
        TokensPages.pemField('openpgp-smime-cert', 'certificate',
                             'certificate',
                             t.html('portalOpenpgp.smime.paste'), t),
        t.html('portalOpenpgp.smime.set')) +
      OpenPgpPages.kemSection(v, t) + '</div>';
  }

  /**
   * AN ML-KEM S/MIME CERTIFICATE THIS REALM ISSUES (#2220): send the
   * ML-KEM public key, decapsulate the ciphertext the answer carries with
   * its private key, send the secret back — a KEM key cannot sign a
   * request, so that is the proof it is yours. The commands are
   * OpenSSL 3.5's, as parameters of the catalog's sentences.
   *
   * @param v - the view
   * @param t - the translator
   * @returns the HTML
   */
  static kemSection(v: Json, t: Json): string {
    const c = v.smimeKemChallenge;
    const head = '<h3>' + t.html('portalOpenpgp.kem.heading') + '</h3>' +
      '<p class="sub">' + t.html('portalOpenpgp.kem.intro',
                                 { mail: v.mail || '—' }) + '</p>';
    const ask = function (label: string): string {
      return '<details class="piv-howto"><summary>' +
        t.html('portalOpenpgp.kem.howTo') + '</summary><p>' +
        t.html('portalOpenpgp.kem.step1') + '</p>' +
        '<pre>openssl genpkey -algorithm ML-KEM-768 -out mlkem.key\n' +
        'openssl pkey -in mlkem.key -pubout</pre></details>' +
        OpenPgpPages.form('smime-kem-challenge',
          TokensPages.pemField('openpgp-kem-key', 'publicKey', 'public-key',
                               t.html('portalOpenpgp.kem.key'), t),
          t.html(label));
    };
    if (!c) {
      return head + ask('portalOpenpgp.kem.ask');
    }
    return head + '<p>' + t.html('portalOpenpgp.kem.step2',
      { algorithm: c.algorithm, at: t.date(c.expiresAt) }) + '</p>' +
      '<pre id="openpgp-kem-ciphertext">' + kit.esc(c.cipherText) +
      '</pre><details class="piv-howto"><summary>' +
      t.html('portalOpenpgp.kem.howTo') + '</summary><pre>base64 -d ' +
      '&gt; challenge.bin\nopenssl pkeyutl -decap -inkey mlkem.key ' +
      '-in challenge.bin -secret secret.bin\nxxd -p -c 64 secret.bin' +
      '</pre></details>' +
      OpenPgpPages.form('smime-kem-issue',
        '<label for="openpgp-kem-secret">' +
        t.html('portalOpenpgp.kem.secret') + '</label><input ' +
        'id="openpgp-kem-secret" name="secret" autocomplete="off" ' +
        'size="66">', t.html('portalOpenpgp.kem.issue')) +
      ask('portalOpenpgp.kem.again');
  }

  /**
   * The ML-KEM certificate just issued, shown once (#2220): the PEM, and
   * a link that saves it beside the private key.
   *
   * @param issued - `view.smimeKemIssued`
   * @param t - the translator
   * @returns the card's HTML
   */
  static kemIssuedCard(issued: Json, t: Json): string {
    const pem = [].concat(issued.chain || [issued.certificate]).join('');
    return '<div class="card"><h2>' +
      t.html('portalOpenpgp.kem.issuedHeading') + '</h2><p>' +
      t.html('portalOpenpgp.kem.issuedSub', { algorithm: issued.algorithm,
                                              serial: issued.serial }) +
      '</p><p><a class="btn" download="smime-mlkem.pem" ' +
      'href="data:application/x-pem-file;charset=utf-8,' +
      kit.esc(encodeURIComponent(pem)) + '">' +
      t.html('portalOpenpgp.kem.save') + '</a></p>' +
      '<textarea readonly rows="8" cols="66" id="openpgp-kem-issued">' +
      kit.esc(pem) + '</textarea></div>';
  }

  /**
   * The page's body.
   *
   * @param view - `GET /account-api/openpgp`'s answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const v = view || {};
    const enrol = OpenPgpPages.enrolOn(ctx);
    return (v.smimeKemIssued
      ? OpenPgpPages.kemIssuedCard(v.smimeKemIssued, t) : '') +
      OpenPgpPages.keyCard(v, t, OpenPgpPages.enrolOn(ctx)) +
      (enrol ? OpenPgpPages.registerCard(v, t) : '') +
      OpenPgpPages.wkdCard(v, t, enrol) + OpenPgpPages.mailCard(v, t);
  }
}

export = OpenPgpPages;
