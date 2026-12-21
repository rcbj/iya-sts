// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_tokens_and_keys.ts
//
// ---------------------------------------------------------------------------
// `/portal/tokens-and-keys`, DRAWN IN THE BROWSER (#2053, rcbj 2026-11-23:
// "The user portal needs to provide a page where a user can register each of
// these application artifacts."). One page, a tab per kind, in the order and
// with the names of the person's Credentials sub-tabs on the console (#2052):
// Hardware tokens, OATH tokens, YubiKey OTP, PIV, SSH user certificates, and
// OpenPGP and S/MIME.
//
// EACH TAB IS THE EXISTING PORTAL CARD, not a copy: `web_tokens.ts`'s
// `heldCard()`, `claimCard()`, `enrolCard()`, `certificatesCard()` and
// `escrowCard()`, `web_mfa.ts`'s `hotpCard()` and `yubiCard()`, and
// `web_openpgp.ts`'s body. Their forms post where they always did —
// `/portal/tokens`, `/portal/mfa`, `/portal/openpgp` — so every one
// reaches the same `/account-api` operation, and the runtime puts what
// it answers back into this page's member for that tab (`members`), so
// the page, its address and its tab stay. `/portal/mfa` is still its own
// page. `/portal/tokens` and `/portal/openpgp` are form targets only
// (#2308): the column no longer lists them, and a bookmark of either
// opens this page on the matching tab.
//
// THE ONE NEW CARD IS SSH's: the person's SSH user certificates, issuing one
// for a pasted OpenSSH public key, and revoking one, over the account API's
// existing `/account-api/ssh/*` operations (`account-api/ssh_user_ca.ts`),
// which take `account:manage` as well as `ssh:certificate`. A certificate is
// shown once, as the answer that issued it.
//
// The page is drawn from `GET /account-api/tokens-and-keys` (the tokens view)
// and composes `GET /account-api/mfa`, `GET /account-api/openpgp` and `GET
// /account-api/ssh/certificates` (`compose`). A member that refuses is drawn
// as a note on its tab.
//
// The tabs are fragments, shown by the stylesheet (`.ptabs`, `:target`):
// no script decides which is open.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import TokensPages = require('./web_tokens');
import MfaPages = require('./web_mfa');
import OpenPgpPages = require('./web_openpgp');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

const PATH = kit.BASE + '/tokens-and-keys';
const SSH = kit.BASE + '/ssh';

/**
 * `/portal/tokens-and-keys`. A static utility class.
 */
class TokensAndKeysPages {
  // The tabs, in the console's order (#2052): the id and its label's key.
  static readonly TABS: Array<{ id: string; label: string }> = [
    { id: 'tk-hardware-tokens', label: 'portalTokens.tk.tab.tokens' },
    { id: 'tk-oath-tokens', label: 'portalTokens.tk.tab.oath' },
    { id: 'tk-yubiotp', label: 'portalTokens.tk.tab.yubiotp' },
    { id: 'tk-piv', label: 'portalTokens.tk.tab.piv' },
    { id: 'tk-ssh', label: 'portalTokens.tk.tab.ssh' },
    { id: 'tk-openpgp', label: 'portalTokens.tk.tab.openpgp' }
  ];

  // The offer key of each tab (#2446). A web_ module logs nothing.
  static readonly TAB_KEYS: Record<string, string> = {
    'tk-hardware-tokens': 'hardware',
    'tk-oath-tokens': 'oath',
    'tk-yubiotp': 'yubiotp',
    'tk-piv': 'piv',
    'tk-ssh': 'ssh',
    'tk-openpgp': 'openpgp'
  };

  /**
   * Whether a card flag is on. Absent offers draw the card.
   *
   * @param ctx - the render context
   * @param key - the `offers.cards` member
   * @returns whether to draw it
   */
  static cardOn(ctx: Json, key: string): boolean {
    const cards = ctx && ctx.me && ctx.me.offers && ctx.me.offers.cards;
    if (!cards) {
      return true;
    }
    return cards[key] !== false;
  }

  /**
   * Whether a tab is offered. Absent offers draw every tab.
   *
   * @param ctx - the render context
   * @param id - the tab's id
   * @returns whether to draw it
   */
  static tabOn(ctx: Json, id: string): boolean {
    const tabs = ctx && ctx.me && ctx.me.offers && ctx.me.offers.tabs;
    if (!tabs) {
      return true;
    }
    const key = TokensAndKeysPages.TAB_KEYS[id] || '';
    return !key || tabs[key] !== false;
  }

  /**
   * The tabs this person is offered, in the console's order.
   *
   * @param ctx - the render context
   * @returns the tabs to draw
   */
  static shownTabs(ctx: Json): Array<{ id: string; label: string }> {
    return TokensAndKeysPages.TABS.filter(function (one): boolean {
      return TokensAndKeysPages.tabOn(ctx, one.id);
    });
  }

  /**
   * A composed member's refusal, as its tab's card.
   *
   * @param v - the member
   * @param t - the translator
   * @returns the card, or '' when the member is drawn
   */
  static refused(v: Json, t: Json): string {
    return v && !v.refused ? '' : '<div class="card"><p class="note">' +
      t.html('portalTokens.tk.unavailable') + '</p></div>';
  }

  /**
   * A download of text the service just showed, as the PIV certificate's
   * is, but an OpenSSH certificate is a line of text rather than PEM.
   *
   * @param id - the link's id
   * @param filename - the name the browser saves
   * @param text - the text
   * @param label - the link's HTML label
   * @returns the HTML
   */
  static textDownload(id: string, filename: string, text: string,
                      label: string): string {
    return '<p><a class="btn" id="' + id + '" download="' + filename +
      '" href="data:text/plain;charset=utf-8,' +
      kit.esc(encodeURIComponent(String(text || ''))) + '">' + label +
      '</a></p>';
  }

  /**
   * The row a serial's dialog draws, escaped for an attribute. The list
   * does not carry the OpenSSH line, and the dialog does not ask for it.
   *
   * @param one - one certificate from the list
   * @returns the attribute value
   */
  static sshCertAttr(one: Json): string {
    return kit.esc(JSON.stringify({
      serialHex: String(one.serialHex || ''),
      keyType: String(one.keyType || ''),
      keyFingerprint: String(one.keyFingerprint || ''),
      principals: [].concat(one.principals || []),
      issuedAt: String(one.issuedAt || ''),
      notAfter: String(one.notAfter || ''),
      authority: String(one.authority || ''),
      hardwareBound: !!one.hardwareBound,
      revoked: !!one.revoked,
      revokedAt: String(one.revokedAt || '')
    }));
  }

  /**
   * The SSH tab: what was just issued, the person's certificates with
   * Revoke, and the issue form.
   *
   * @param v - `GET /account-api/ssh/certificates`' answer; `certificates`
   *   is one page and `paging` says which
   * @param answer - what the issue answered, once, or null
   * @param t - the translator
   * @param username - the person, the default principal
   * @param ctx - the render context, for the pager; omitted, no pager
   * @returns the HTML
   */
  static sshCards(v: Json, answer: Json, t: Json, username: string,
                  ctx?: Json): string {
    const refused = TokensAndKeysPages.refused(v, t);
    if (refused) {
      return refused;
    }
    const rows: Json[] = v.certificates || [];
    const limits = v.lifetimes || {};
    const nav = ctx ? kit.pageNav(PATH, ctx.query, v.paging, 'sshPage', t,
                                  false, 'tk-ssh') : '';
    const issued = answer && answer.certificate
      ? '<div class="card fresh" id="ssh-issued"><h2>' +
        t.html('portalTokens.tk.ssh.issuedHeading') + '</h2><p>' +
        t.html('portalTokens.tk.ssh.issuedWhat') + '</p>' +
        TokensAndKeysPages.textDownload('ssh-issued-download',
          'ssh-user-cert.pub', String(answer.certificate),
          t.html('portalTokens.tk.ssh.save')) +
        '<textarea readonly rows="6" name="certificate">' +
        kit.esc(answer.certificate) + '</textarea>' +
        (answer.pqcCertificate
          ? '<p class="note">' + t.html('portalTokens.tk.ssh.pqcWhat') +
            '</p>' + TokensAndKeysPages.textDownload(
              'ssh-issued-pqc-download', 'ssh-user-cert-pqc.pub',
              String(answer.pqcCertificate),
              t.html('portalTokens.tk.ssh.savePqc')) +
            '<textarea readonly rows="6" name="pqc-certificate">' +
            kit.esc(answer.pqcCertificate) + '</textarea>' : '') +
        '</div>'
      : '';
    const list = rows.length
      ? '<table class="sshcerts"><tr><th class="serial">' +
        t.html('portalTokens.tk.ssh.serial') +
        '</th><th>' + t.html('portalTokens.tk.ssh.key') + '</th><th>' +
        t.html('portalTokens.tk.ssh.principals') + '</th><th>' +
        t.html('portalTokens.tk.ssh.expires') + '</th><th></th></tr>' +
        rows.map(function (one: Json): string {
          return '<tr><td class="serial"><a href="#tk-ssh" ' +
            'class="piv-cert-open" data-ssh-cert="' +
            TokensAndKeysPages.sshCertAttr(one) + '"><code>' +
            kit.esc(one.serialHex) + '</code></a>' +
            (one.authority === 'ssh-mldsa-65' ? ' (ML-DSA)' : '') +
            '</td><td>' + kit.esc(one.keyType) + '<br><code>' +
            kit.esc(one.keyFingerprint) + '</code>' +
            (one.hardwareBound ? ' (' +
              t.html('portalTokens.tk.ssh.hardware') + ')' : '') +
            '</td><td>' + kit.esc((one.principals || []).join(', ')) +
            '</td><td>' + (one.notAfter ? t.date(one.notAfter) : '') +
            (one.revoked ? ' (' + t.html('portalTokens.tk.ssh.revoked') +
              ')' : '') + '</td><td>' + (one.revoked ? ''
              : '<form method="post" action="' + SSH + '/revoke">' +
                '<input type="hidden" name="serialHex" value="' +
                kit.esc(one.serialHex) + '"><button type="submit" ' +
                'class="danger">' + t.html('portalTokens.tk.ssh.revoke') +
                '</button></form>') + '</td></tr>';
        }).join('') + '</table>' + nav
      : '<p id="ssh-none">' + t.html('portalTokens.tk.ssh.none') + '</p>';
    return issued + '<div class="card" id="ssh"><h2>' +
      t.html('portalTokens.tk.ssh.heading') + '</h2><p class="sub">' +
      t.html('portalTokens.tk.ssh.intro') + '</p>' + list + '</div>' +
      '<div class="card"><h2>' +
      t.html('portalTokens.tk.ssh.issueHeading') + '</h2><p class="sub">' +
      t.html('portalTokens.tk.ssh.issueIntro', {
        software: String(limits.softwareSeconds || ''),
        hardware: String(limits.hardwareSeconds || '') }) + '</p>' +
      '<form method="post" action="' + SSH + '" data-array="principals" ' +
      'data-integer="lifetimeS">' +
      TokensPages.pemField('ssh-key', 'publicKey', 'openssh-public',
        t.html('portalTokens.tk.ssh.publicKey'), t, {
          rows: 3, required: true, spellcheck: false,
          placeholder: 'ssh-ed25519 AAAA...'
        }) +
      '<div class="row"><label for="ssh-principals">' +
      t.html('portalTokens.tk.ssh.principalsLabel') + '</label>' +
      '<input type="text" id="ssh-principals" name="principals" required ' +
      'maxlength="1024" value="' + kit.esc(username) + '"></div>' +
      '<div class="row"><label for="ssh-lifetime">' +
      t.html('portalTokens.tk.ssh.lifetime') + '</label>' +
      '<input type="number" id="ssh-lifetime" name="lifetimeS" min="60" ' +
      'max="3600" step="1"></div>' +
      '<button type="submit">' + t.html('portalTokens.tk.ssh.issue') +
      '</button></form></div>';
  }

  /**
   * The page's body: the tab bar, then a panel per tab.
   *
   * @param view - the tokens view, with `mfa`, `openpgp`, `ssh` and, once,
   *   `sshAnswer`
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const v = view || {};
    const mfa = v.mfa || null;
    const pgp = v.openpgp || null;
    const me = (ctx.me && ctx.me.user && ctx.me.user.username) || '';
    // Enrolment on the PIV tab follows `piv.offered` (#2446). Absent
    // offers draw the forms, so a caller with no `me` is unchanged.
    const pivEnrol = TokensAndKeysPages.cardOn(ctx, 'pivEnrol');
    const shown = TokensAndKeysPages.shownTabs(ctx);
    const panels: Record<string, string> = {
      'tk-hardware-tokens': TokensPages.heldCard(v, t, ctx),
      'tk-oath-tokens': TokensPages.claimCard(t) +
        (TokensAndKeysPages.refused(mfa, t) || MfaPages.hotpCard(mfa, t)),
      'tk-yubiotp': TokensAndKeysPages.refused(mfa, t) ||
        MfaPages.yubiCard(mfa, t),
      'tk-piv': TokensPages.enrolCard(v, t, pivEnrol) +
        TokensPages.certificatesCard(v, t) +
        TokensPages.escrowCard(v, t, pivEnrol),
      'tk-ssh': TokensAndKeysPages.sshCards(v.ssh || null,
                                            v.sshAnswer || null, t, me, ctx),
      'tk-openpgp': TokensAndKeysPages.refused(pgp, t) ||
        OpenPgpPages.render(pgp, ctx)
    };
    return '<div class="ptabs"><nav class="ptabbar" aria-label="' +
      kit.esc(t.text('portalTokens.tk.tabs')) + '">' +
      shown.map(function (one, n: number): string {
        return '<a href="#' + one.id + '"' + (n === 0 ? ' class="first"'
                                                       : '') + '>' +
          t.html(one.label) + '</a>';
      }).join('') + '</nav>' +
      shown.map(function (one, n: number): string {
        return '<section class="ptabpanel' + (n === 0 ? ' first' : '') +
          '" id="' + one.id + '">' + panels[one.id] + '</section>';
      }).join('') + '</div>';
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: PATH, operation: '/account-api/tokens-and-keys',
      compose: { mfa: '/account-api/mfa', openpgp: '/account-api/openpgp',
                 ssh: '/account-api/ssh/certificates' },
      members: { [kit.BASE + '/tokens']: '', [kit.BASE + '/mfa']: 'mfa',
                 [kit.BASE + '/openpgp']: 'openpgp', [SSH]: 'ssh',
                 [SSH + '/revoke']: 'ssh' },
      render: TokensAndKeysPages.render }
  ];
}

export = TokensAndKeysPages;
