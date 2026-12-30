// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_hardware_tokens.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → HARDWARE TOKENS (#1955 P1), drawn in the browser from `GET
// /admin-api/hardware-tokens` (`mgmt-api/hardware_tokens_api.ts`): the
// realm's physical security keys and smart cards, each recorded from its own
// attestation (`common/hardware_tokens.ts`), paged and searched by serial or
// person, with a "Report lost" button on each active one, which posts
// `lost` to `/admin/hardware-tokens` and so reaches `POST
// /admin-api/hardware-tokens/lost` (rule 7).
//
// IN DIRECTORY because its store is somebody's and it is a destination
// (`admin-ui/CLAUDE.md`, the filing rule): the device register's sibling,
// beside it. Two tabs, framed as every Directory tab is; the lead is the
// Metadata:
//
//   * `tokens`, the register's list (P1);
//   * `oath` (#1955 P4), the imported OATH token inventory, composed from
//     `GET /admin-api/hardware-tokens/oath` under its own query names
//     (`oq`, `ostatus`, `opage`, so its pager moves its list and not the
//     register's), with the import form (a PSKC seed file pasted or loaded
//     from disk into the textarea in the browser, and its pre-shared key or
//     password, which the browser sends once and nothing keeps), an Assign
//     form on each unassigned token and Remove on each that is not
//     assigned. Each posts to `/admin/hardware-tokens` and so reaches `POST
//     /admin-api/hardware-tokens/{import-pskc,assign-oath,
//     name-oath-maker,remove-oath}`.
//
// #2071 adds the `yubiotp` tab — the imported YubiKey OTP inventory,
// composed from `GET /admin-api/hardware-tokens/yubiotp` under `yq`,
// `ystatus` and `ypage`, with its CSV import form, Assign on each unassigned
// token (a person and one OTP) and Remove on each that is not assigned,
// posting `{import,assign,remove}-yubiotp` — and an Issue form on the SSH
// tab, posting `issue-ssh`, which the person's SSH sub-tab draws with the
// person fixed (rule 7: each of those operations had no console control).
//
// #1955 P2 adds two tabs: Enrol PIV (the PIV enrolment form for a named
// person: the slot profile, the request and the two attestation
// certificates, posting `enrol-piv`) and Escrowed keys (a person's escrowed
// piv-key-management certificates, the view's `escrowed` when the search
// names a person, each with "Recover key", posting `recover-key`, which the
// access-control policy decides on PIV_KEY_RECOVERY). What either act hands
// over is drawn once by `web_answers.ts`.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');

type Json = any;

const PAGE = '/admin/hardware-tokens';

/**
 * Draws Directory → Hardware tokens from its view.
 */
class HardwareTokensPage {
  /**
   * One token's credentials, a line each.
   *
   * @param t - the translator
   * @param r - the token
   * @returns the HTML
   */
  static credentialsCell(t: Json, r: Json): string {
    const esc = WebKit.esc;
    const list: Json[] = r.credentials || [];
    return list.length ? list.map(function (c: Json): string {
      return '<code>' + esc(c.kind) + '</code> ' +
        esc(c.label || String(c.ref).slice(0, 24)) +
        (c.algorithm ? ' <small>' + esc(c.algorithm) + '</small>' : '') +
        (c.holder && c.holder !== r.holder
          ? ' <small>(' + esc(c.holder) + ')</small>' : '') +
        (c.smartCard ? ' <small>' +
          t.html('consoleHardwareTokens.smartCard') + '</small>' : '') +
        (c.retired ? ' <strong>' + t.html('consoleHardwareTokens.retired') +
          '</strong>' : '');
    }).join('<br>') : '—';
  }

  // THE REGISTER'S TABLE, drawn by the tokens tab and, with the person
  // fixed, by that person's Hardware tokens sub-tab on Directory → Users
  // (#2052): one table, so the two cannot disagree about a token.
  /**
   * The acts on a row: report a token lost or stolen, or unblock one that
   * was (#3147), which asks for a reason.
   *
   * @param t - the translator
   * @param r - the token's row
   * @param c - the render context
   * @returns the forms; nothing for a reader who may not write
   */
  static lossForms(t: Json, r: Json, c: Json): string {
    const esc = WebKit.esc;
    const open = '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="key" value="' + esc(r.key) + '">';
    if (!c.write) {
      return '';
    }
    if (r.blocked) {
      return open + '<input type="hidden" name="action" value="unblock">' +
        '<label>' + t.html('consoleHardwareTokens.unblockReason') + ' ' +
        ReasonField.control('tokenBack', t, { max: 256, required: true }) +
        '</label> ' +
        '<button type="submit">' + t.html('consoleHardwareTokens.unblock') +
        '</button></form>';
    }
    return ['lost', 'stolen'].map(function (reason: string): string {
      return open + '<input type="hidden" name="action" value="lost">' +
        '<input type="hidden" name="reason" value="' + reason + '">' +
        '<label>' + t.html('consoleUsers.mfaSection.evidenceLabel') + ' ' +
        '<input type="text" name="evidence" required minlength="8" ' +
        'maxlength="500"></label> ' +
        '<button class="danger" type="submit">' +
        t.html('consoleHardwareTokens.' + (reason === 'stolen'
          ? 'reportStolen' : 'reportLost')) + '</button></form>';
    }).join(' ');
  }

  /**
   * That a file named no maker (#3195), and the form that names it.
   *
   * @param t - the translator
   * @param key - the token's key
   * @param action - the act, or '' where it cannot be named here
   * @returns the HTML
   */
  static makerNote(t: Json, key: string, action: string): string {
    const esc = WebKit.esc;
    const label = esc(t.text('consoleHardwareTokens.oath.maker'));
    return '<br><strong>' + t.html('consoleHardwareTokens.oath.noMaker') +
      '</strong>' + (action
        ? ' <form method="post" action="' + PAGE + '" class="inline">' +
          '<input type="hidden" name="action" value="' + action + '">' +
          '<input type="hidden" name="key" value="' + esc(key) + '">' +
          '<input type="text" name="manufacturer" size="16" ' +
          'maxlength="128" required aria-label="' + label +
          '" placeholder="' + label + '">' +
          '<button type="submit">' +
          t.html('consoleHardwareTokens.oath.nameMaker') +
          '</button></form>' : '');
  }

  /**
   * That a token's device may have a second record (#3195), and in the list
   * of them a Merge for each: the record that names a maker stays.
   *
   * @param t - the translator
   * @param r - the token's row
   * @param c - the render context
   * @returns the HTML; nothing for a token with no other record
   */
  static duplicateNote(t: Json, r: Json, c: Json): string {
    const esc = WebKit.esc;
    const others: string[] = r.duplicateOf || [];
    if (!r.possibleDuplicate && !others.length) {
      return '';
    }
    return '<br><strong>' +
      t.html('consoleHardwareTokens.maybeDuplicate') + '</strong>' +
      others.map(function (other: string): string {
        const swap = !r.namesMaker;
        return '<br><code>' + esc(other) + '</code>' + (c.write
          ? ' <form method="post" action="' + PAGE + '" class="inline">' +
            '<input type="hidden" name="action" value="merge">' +
            '<input type="hidden" name="key" value="' +
            esc(swap ? other : r.key) + '">' +
            '<input type="hidden" name="duplicate" value="' +
            esc(swap ? r.key : other) + '">' +
            // The browser asks for the tick: a merge cannot be undone.
            '<label><input type="checkbox" required> ' +
            t.html('consoleHardwareTokens.mergeConfirm') + '</label> ' +
            '<button class="danger" type="submit">' +
            t.html('consoleHardwareTokens.merge') + '</button></form>' : '');
      }).join('');
  }

  /**
   * The tokens table, a Report lost on each active token.
   *
   * @param t - the translator
   * @param tokens - the tokens to draw
   * @param c - the render context
   * @returns the HTML
   */
  static tokensTable(t: Json, tokens: Json[], c: Json): string {
    const esc = WebKit.esc;
    const rows = tokens.map(function (r: Json): string {
      const lost = r.status === 'lost';
      return '<tr><td>' + esc(r.model || r.vendor) + '<br><small><code>' +
        esc(r.key) + '</code></small></td><td>' + esc(r.holder || '—') +
        (r.shared ? '<br><strong>' + t.html('consoleHardwareTokens.shared') +
          '</strong>' : '') +
        '</td><td>' + esc((r.evidenceSources || []).join(', ')) +
        '</td><td>' + HardwareTokensPage.credentialsCell(t, r) + '</td><td>' +
        (lost ? t.html('consoleHardwareTokens.' +
                       (r.lossReason === 'stolen' ? 'stolenOn' : 'lostOn'),
                       { at: WebKit.instantText(r.lostAt), by: r.lostBy })
              : t.html('consoleHardwareTokens.active')) +
        (r.unblockedAt ? '<br><small>' +
          t.html('consoleHardwareTokens.unblockedOn', {
            at: WebKit.instantText(r.unblockedAt),
            by: r.unblockedBy, why: r.unblockReason }) + '</small>' : '') +
        // #3182: the same number under another maker, in use.
        ((r.sameSerial || []).length ? '<br><strong>' +
          t.html('consoleHardwareTokens.sameSerial',
                 { keys: r.sameSerial.join(', ') }) + '</strong>' : '') +
        (r.sameSerialCheck === 'more' ? '<br><small>' +
          t.html('consoleHardwareTokens.sameSerialMore') + '</small>' : '') +
        (r.sameSerialCheck === 'unchecked' ? '<br><small>' +
          t.html('consoleHardwareTokens.sameSerialUnchecked') + '</small>'
          : '') +
        (r.vendor === 'unknown' ? HardwareTokensPage.makerNote(t, r.key,
          c.write ? 'name-maker' : '') : '') +
        HardwareTokensPage.duplicateNote(t, r, c) +
        '</td><td>' + HardwareTokensPage.lossForms(t, r, c) + '</td></tr>';
    }).join('');
    const table = tokens.length
      ? '<div class="wide"><table class="grid"><thead><tr><th>' +
        t.html('consoleHardwareTokens.thToken') + '</th><th>' +
        t.html('consoleHardwareTokens.thHolder') + '</th><th>' +
        t.html('consoleHardwareTokens.thEvidence') + '</th><th>' +
        t.html('consoleHardwareTokens.thCredentials') + '</th><th>' +
        t.html('consoleHardwareTokens.thStatus') + '</th><th></th></tr>' +
        '</thead><tbody>' + rows + '</tbody></table></div>'
      : WebKit.note(t.html('consoleHardwareTokens.none'));
    return table;
  }

  /**
   * Draws the page's body.
   *
   * @param view - `GET /admin-api/hardware-tokens`'s answer
   * @param ctx - the render context: the translator, the page's query and
   *   whether the reader may write
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const esc = WebKit.esc;
    const self = HardwareTokensPage;
    const params: Json = {};
    if (v.q) {
      params.q = v.q;
    }
    if (v.status) {
      params.status = v.status;
    }
    const nav = WebKit.pageNavPair(PAGE, params, v.paging, t);
    // The fragment is the tokens tab. A GET with none reloads onto
    // Metadata, and this list stays on this panel.
    const filters = '<form method="get" action="' + PAGE +
      '#hardware-tokens-tab-tokens">' +
      '<div class="formrow"><label for="hwt-q">' +
      t.html('consoleHardwareTokens.search') + '</label>' +
      '<input type="text" id="hwt-q" name="q" size="24" maxlength="256" ' +
      'value="' + esc(v.q || '') + '"><label for="hwt-status">' +
      t.html('consoleHardwareTokens.status') + '</label>' +
      '<select id="hwt-status" name="status">' +
      ['', 'active', 'lost', 'shared',
       'duplicate'].map(function (s: string): string {
        return '<option value="' + s + '"' + (s === (v.status || '')
          ? ' selected' : '') + '>' + (s === 'active'
            ? t.html('consoleHardwareTokens.active')
            : (s === 'lost' ? t.html('consoleHardwareTokens.lost')
              : (s === 'shared' ? t.html('consoleHardwareTokens.shared')
                : (s === 'duplicate'
                  ? t.html('consoleHardwareTokens.duplicates')
                  : t.html('consoleHardwareTokens.any'))))) +
          '</option>';
      }).join('') + '</select><button type="submit">' +
      t.html('consoleHardwareTokens.filter') + '</button></div></form>';
    const table = self.tokensTable(t, v.tokens || [], c);
    // A NODE THAT CANNOT TELL (#3147) refuses these credentials, said first.
    const check = v.blockCheck || {};
    const refusing = !check.refusing ? ''
      : WebKit.warn(t.html(check.why === 'switched-off'
        ? 'consoleHardwareTokens.refusingOff'
        : 'consoleHardwareTokens.refusingBehind'));
    return refusing + WebKit.note(t.html('consoleHardwareTokens.lead'),
                       t.text('consoleHardwareTokens.whatThisIs')) +
      '<h2 data-tab="tokens">' + t.html('console.nav.hardware-tokens') +
      '</h2>' +
      WebKit.frame(filters + (v.capped
        ? WebKit.note(t.html('consoleHardwareTokens.capped')) : '') +
        (v.status === 'duplicate'
          ? WebKit.note(t.html('consoleHardwareTokens.duplicateWhat')) : '') +
        nav.head + table + nav.foot +
        WebKit.note(t.html('consoleHardwareTokens.lostWhat')) +
        WebKit.note(t.html('consoleHardwareTokens.blockedWhat'))) +
      '<h2 data-tab="oath">' + t.html('consoleHardwareTokens.oath.heading') +
      '</h2>' + self.oathTab(v, c) +
      '<h2 data-tab="yubiotp">' +
      t.html('consoleHardwareTokens.yubi.heading') + '</h2>' +
      self.yubiTab(v, c) +
      '<h2 data-tab="enrol">' + t.html('consoleHardwareTokens.enrolTab') +
      '</h2>' + WebKit.frame(self.enrolForm(t, v, c)) +
      '<h2 data-tab="escrow">' + t.html('consoleHardwareTokens.escrowTab') +
      '</h2>' + WebKit.frame(self.escrowList(t, v, c)) +
      '<h2 data-tab="ssh">' + t.html('consoleHardwareTokens.sshTab') +
      '</h2>' + WebKit.frame(self.sshList(t, v, c)) +
      self.sshIssueForm(t, c, '');
  }

  /**
   * The SSH Issue form (#2071): a person and one public key, posting
   * `issue-ssh`; with `user`, for that person alone.
   *
   * @param t - the translator
   * @param c - the render context
   * @param user - the person the form is fixed to, or '' for a field
   * @returns the HTML, framed; nothing for a reader who may not write
   */
  static sshIssueForm(t: Json, c: Json, user: string): string {
    const esc = WebKit.esc;
    if (!c.write) {
      return '';
    }
    const id = user ? 'ucred-ssh' : 'hwt-ssh';
    return WebKit.frame('<h3>' +
      t.html('consoleHardwareTokens.ssh.issueHeading') + '</h3>' +
      WebKit.note(t.html('consoleHardwareTokens.ssh.issueLead')) +
      '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="issue-ssh">' +
      (user
        ? '<input type="hidden" name="username" value="' + esc(user) + '">'
        : '<div class="formrow"><label for="' + id + '-user">' +
          t.html('consoleHardwareTokens.ssh.issueUser') + '</label>' +
          '<input type="text" id="' + id + '-user" name="username" ' +
          'size="24" maxlength="256" required></div>') +
      '<label for="' + id + '-key">' +
      t.html('consoleHardwareTokens.ssh.publicKey') + '</label>' +
      '<textarea id="' + id + '-key" name="publicKey" rows="3" cols="64" ' +
      'maxlength="8192" required placeholder="ssh-ed25519 AAAA… ' +
      'user@host"></textarea>' +
      '<div class="formrow"><label for="' + id + '-principals">' +
      t.html('consoleHardwareTokens.ssh.principals') + '</label>' +
      '<input type="text" id="' + id + '-principals" name="principals" ' +
      'size="32" maxlength="1024" value="' + esc(user) + '">' +
      '<label for="' + id + '-lifetime">' +
      t.html('consoleHardwareTokens.ssh.lifetime') + '</label>' +
      '<input type="text" id="' + id + '-lifetime" name="lifetimeS" ' +
      'size="8" maxlength="16" inputmode="numeric"></div>' +
      '<div class="formrow"><button type="submit">' +
      t.html('consoleHardwareTokens.ssh.issueButton') + '</button></div>' +
      '</form>');
  }

  /**
   * The YubiKey OTP inventory's rows (#2071): Assign on each unassigned
   * token and Remove on each that is not assigned.
   *
   * @param t - the translator
   * @param tokens - the rows to draw
   * @param c - the render context
   * @param acts - whether to draw the two acts
   * @returns the HTML
   */
  static yubiTable(t: Json, tokens: Json[], c: Json,
                   acts: boolean): string {
    const esc = WebKit.esc;
    const statusName = function (s: string): string {
      return s === 'assigned'
        ? t.html('consoleHardwareTokens.oath.status.assigned')
        : (s === 'retired'
          ? t.html('consoleHardwareTokens.oath.status.retired')
          : t.html('consoleHardwareTokens.oath.status.unassigned'));
    };
    if (!tokens.length) {
      return WebKit.note(t.html('consoleHardwareTokens.yubi.none'));
    }
    const rows = tokens.map(function (r: Json): string {
      const assign = acts && c.write && r.status === 'unassigned'
        ? '<form method="post" action="' + PAGE + '" class="inline">' +
          '<input type="hidden" name="action" value="assign-yubiotp">' +
          '<input type="hidden" name="serial" value="' + esc(r.serial) +
          '"><input type="text" name="username" size="14" ' +
          'maxlength="256" required aria-label="' +
          esc(t.text('consoleHardwareTokens.oath.assignTo')) +
          '" placeholder="' +
          esc(t.text('consoleHardwareTokens.oath.assignTo')) + '">' +
          '<input type="text" name="otp" size="20" maxlength="64" ' +
          'autocomplete="off" aria-label="' +
          esc(t.text('consoleHardwareTokens.person.yubiOtp')) +
          '" placeholder="' +
          esc(t.text('consoleHardwareTokens.person.yubiOtp')) + '">' +
          '<button type="submit">' +
          t.html('consoleHardwareTokens.oath.assign') + '</button></form>'
        : '';
      const remove = acts && c.write && r.status !== 'assigned'
        ? ' <form method="post" action="' + PAGE + '" class="inline">' +
          '<input type="hidden" name="action" value="remove-yubiotp">' +
          '<input type="hidden" name="serial" value="' + esc(r.serial) +
          '"><button class="danger" type="submit">' +
          t.html('consoleHardwareTokens.oath.remove') + '</button></form>'
        : '';
      return '<tr><td><code>' + esc(r.serial) + '</code></td><td><code>' +
        esc(r.publicId) + '</code></td><td>' + statusName(r.status) +
        (r.holder ? '<br>' + esc(r.holder) : '') + '</td><td>' +
        esc(r.importedAt) + (r.assignedAt ? '<br><small>' +
          esc(r.assignedAt) + '</small>' : '') + '</td>' +
        (acts ? '<td>' + assign + remove + '</td>' : '') + '</tr>';
    }).join('');
    return '<table class="grid"><thead><tr><th>' +
      t.html('consoleHardwareTokens.yubi.thSerial') + '</th><th>' +
      t.html('consoleHardwareTokens.yubi.thPublicId') + '</th><th>' +
      t.html('consoleHardwareTokens.thStatus') + '</th><th>' +
      t.html('consoleHardwareTokens.oath.thImported') + '</th>' +
      (acts ? '<th></th>' : '') + '</tr></thead><tbody>' + rows +
      '</tbody></table>';
  }

  /**
   * The YubiKey OTP tab (#2071): the inventory, its filters, the CSV
   * import form and each token's acts.
   *
   * @param v - the page's view, the inventory composed as `yubiotp`
   * @param c - the render context
   * @returns the tab's HTML
   */
  static yubiTab(v: Json, c: Json): string {
    const t = c.t;
    const esc = WebKit.esc;
    const y = v.yubiotp || { tokens: [], paging: { pages: 1 } };
    const refused = HardwareTokensPage.refusedNote(t, y);
    const params: Json = {};
    if (v.q) {
      params.q = v.q;
    }
    if (v.status) {
      params.status = v.status;
    }
    if (y.q) {
      params.yq = y.q;
    }
    if (y.status) {
      params.ystatus = y.status;
    }
    // THE TAB'S OWN PAGE PARAMETER, so its pager moves this list only.
    const nav = WebKit.pageNavPair(PAGE, params,
      Object.assign({}, y.paging || { pages: 1 }, { param: 'ypage' }), t);
    const filters = '<form method="get" action="' + PAGE +
      '#hardware-tokens-tab-yubiotp">' +
      '<div class="formrow"><label for="yubi-q">' +
      t.html('consoleHardwareTokens.search') + '</label>' +
      '<input type="text" id="yubi-q" name="yq" size="24" maxlength="256" ' +
      'value="' + esc(y.q || '') + '"><label for="yubi-status">' +
      t.html('consoleHardwareTokens.status') + '</label>' +
      '<select id="yubi-status" name="ystatus">' +
      ['', 'unassigned', 'assigned', 'retired'].map(function (s: string) {
        return '<option value="' + s + '"' + (s === (y.status || '')
          ? ' selected' : '') + '>' + (s === 'unassigned'
            ? t.html('consoleHardwareTokens.oath.status.unassigned')
            : (s === 'assigned'
              ? t.html('consoleHardwareTokens.oath.status.assigned')
              : (s === 'retired'
                ? t.html('consoleHardwareTokens.oath.status.retired')
                : t.html('consoleHardwareTokens.any')))) + '</option>';
      }).join('') + '</select><button type="submit">' +
      t.html('consoleHardwareTokens.filter') + '</button></div></form>';
    const importForm = !c.write ? '' : WebKit.frame(
      '<h3>' + t.html('consoleHardwareTokens.yubi.importHeading') + '</h3>' +
      WebKit.note(t.html('consoleHardwareTokens.yubi.importLead')) +
      '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="import-yubiotp">' +
      '<div class="formrow"><label for="yubi-csv">' +
      t.html('consoleHardwareTokens.yubi.file') + '</label>' +
      '<textarea id="yubi-csv" name="csv" rows="8" cols="64" required ' +
      'placeholder="serial,public_id,private_id,key"></textarea></div>' +
      '<div class="formrow"><button type="button" class="secondary" ' +
      'data-load-file="yubi-csv-file">' +
      t.html('consoleHardwareTokens.oath.load') + '</button>' +
      '<input type="file" id="yubi-csv-file" hidden ' +
      'accept=".csv,text/csv,text/plain" data-load-into="yubi-csv"></div>' +
      '<div class="formrow"><button type="submit">' +
      t.html('consoleHardwareTokens.oath.import') + '</button></div>' +
      '</form>');
    return WebKit.frame(filters + (refused || ((y.capped
      ? WebKit.note(t.html('consoleHardwareTokens.capped')) : '') +
      nav.head + HardwareTokensPage.yubiTable(t, y.tokens || [], c, true) +
      nav.foot)) + WebKit.note(t.html('consoleHardwareTokens.yubi.what'))) +
      importForm;
  }

  /**
   * A person's SSH user certificates, when the search names a person (the
   * #1955 review): each revocable, which puts it on the realm's KRL.
   *
   * @param t - the translator
   * @param v - the view
   * @param c - the render context
   * @returns the HTML
   */
  static sshList(t: Json, v: Json, c: Json): string {
    const esc = WebKit.esc;
    const rows: Json[] = v.sshCertificates || [];
    const lead = WebKit.note(t.html('consoleHardwareTokens.sshWhat'));
    if (!v.q) {
      return lead + WebKit.note(t.html('consoleHardwareTokens.sshSearch'));
    }
    if (!rows.length) {
      return lead + WebKit.note(t.html('consoleHardwareTokens.sshNone',
                                       { who: v.q }));
    }
    return lead + '<table class="grid"><thead><tr><th>' +
      t.html('consoleHardwareTokens.sshSerial') + '</th><th>' +
      t.html('consoleHardwareTokens.sshKey') + '</th><th>' +
      t.html('consoleHardwareTokens.sshPrincipals') + '</th><th>' +
      t.html('consoleHardwareTokens.sshExpires') + '</th><th></th></tr>' +
      '</thead><tbody>' + rows.map(function (r: Json): string {
        return '<tr><td><code>' + esc(r.serialHex) + '</code>' +
          (r.authority === 'ssh-mldsa-65' ? ' <small>ML-DSA</small>' : '') +
          '</td><td>' + esc(r.keyType) + '<br><small><code>' +
          esc(r.keyFingerprint) + '</code></small>' +
          (r.hardwareBound ? ' <small>' +
            t.html('consoleHardwareTokens.sshHardware') + '</small>' : '') +
          '</td><td>' + esc((r.principals || []).join(', ')) + '</td><td>' +
          esc(r.notAfter) + (r.revoked ? ' <strong>' +
            t.html('consoleHardwareTokens.sshRevoked') + '</strong>' : '') +
          '</td><td>' + (c.write && !r.revoked
            ? '<form method="post" action="' + PAGE + '" class="inline">' +
              '<input type="hidden" name="action" value="revoke-ssh">' +
              '<input type="hidden" name="username" value="' + esc(v.q) +
              '"><input type="hidden" name="serial" value="' +
              esc(r.serialHex) + '"><button class="danger" type="submit">' +
              t.html('consoleHardwareTokens.sshRevoke') + '</button></form>'
            : '') + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  /**
   * The OATH tab (#1955 P4): the inventory, its filters and the forms.
   *
   * @param v - the page's view, the inventory composed as `oath`
   * @param c - the render context
   * @returns the tab's HTML
   */
  static oathTab(v: Json, c: Json): string {
    const t = c.t;
    const esc = WebKit.esc;
    const o = v.oath || { tokens: [], paging: { pages: 1 } };
    const params: Json = {};
    if (v.q) {
      params.q = v.q;
    }
    if (v.status) {
      params.status = v.status;
    }
    if (o.q) {
      params.oq = o.q;
    }
    if (o.status) {
      params.ostatus = o.status;
    }
    // THE TAB'S OWN PAGE PARAMETER, so its pager moves this list only.
    const nav = WebKit.pageNavPair(PAGE, params,
      Object.assign({}, o.paging || { pages: 1 }, { param: 'opage' }), t);
    const statusName = function (s: string): string {
      return s === 'unassigned'
        ? t.html('consoleHardwareTokens.oath.status.unassigned')
        : (s === 'assigned'
          ? t.html('consoleHardwareTokens.oath.status.assigned')
          : (s === 'retired'
            ? t.html('consoleHardwareTokens.oath.status.retired')
            : t.html('consoleHardwareTokens.any')));
    };
    // The OATH tab's own fragment: the tokens filter above names the
    // other panel, and a GET with none shows Metadata.
    const filters = '<form method="get" action="' + PAGE +
      '#hardware-tokens-tab-oath">' +
      '<div class="formrow"><label for="oath-q">' +
      t.html('consoleHardwareTokens.search') + '</label>' +
      '<input type="text" id="oath-q" name="oq" size="24" maxlength="256" ' +
      'value="' + esc(o.q || '') + '"><label for="oath-status">' +
      t.html('consoleHardwareTokens.status') + '</label>' +
      '<select id="oath-status" name="ostatus">' +
      ['', 'unassigned', 'assigned', 'retired'].map(function (s: string) {
        return '<option value="' + s + '"' + (s === (o.status || '')
          ? ' selected' : '') + '>' + statusName(s) + '</option>';
      }).join('') + '</select><button type="submit">' +
      t.html('consoleHardwareTokens.filter') + '</button></div></form>';
    const tokens: Json[] = o.tokens || [];
    const rows = tokens.map(function (r: Json): string {
      const assign = r.status === 'unassigned' && c.write
        ? '<form method="post" action="' + PAGE + '" class="inline">' +
          '<input type="hidden" name="action" value="assign-oath">' +
          '<input type="hidden" name="key" value="' + esc(r.key) + '">' +
          '<input type="text" name="username" size="16" maxlength="256" ' +
          'required aria-label="' +
          esc(t.text('consoleHardwareTokens.oath.assignTo')) +
          '" placeholder="' +
          esc(t.text('consoleHardwareTokens.oath.assignTo')) + '">' +
          '<button type="submit">' +
          t.html('consoleHardwareTokens.oath.assign') + '</button></form>'
        : '';
      const remove = r.status !== 'assigned' && c.write
        ? ' <form method="post" action="' + PAGE + '" class="inline">' +
          '<input type="hidden" name="action" value="remove-oath">' +
          '<input type="hidden" name="key" value="' + esc(r.key) + '">' +
          '<button class="danger" type="submit">' +
          t.html('consoleHardwareTokens.oath.remove') + '</button></form>'
        : '';
      // #3195: a file that named no maker.
      const maker = r.vendor ? '' : HardwareTokensPage.makerNote(t, r.key,
        r.status === 'unassigned' && c.write ? 'name-oath-maker' : '');
      return '<tr><td>' + esc(r.model || r.vendor) + '<br><small><code>' +
        esc(r.key) + '</code></small>' + maker + '</td><td><code>' +
        esc(r.kind) +
        '</code> ' + esc(String(r.digits)) + ' ' +
        t.html('consoleHardwareTokens.oath.digits') +
        (r.kind === 'totp' ? ', ' + esc(String(r.period)) + ' s' : '') +
        '</td><td>' + statusName(r.status) +
        (r.holder ? '<br>' + esc(r.holder) : '') + '</td><td>' +
        esc(r.importedAt) + '<br><small>' + esc(r.importedBy) + ', ' +
        esc(r.protection) + '</small></td><td>' + assign + remove +
        '</td></tr>';
    }).join('');
    const table = tokens.length
      ? '<table class="grid"><thead><tr><th>' +
        t.html('consoleHardwareTokens.thToken') + '</th><th>' +
        t.html('consoleHardwareTokens.oath.thKind') + '</th><th>' +
        t.html('consoleHardwareTokens.thStatus') + '</th><th>' +
        t.html('consoleHardwareTokens.oath.thImported') + '</th><th></th>' +
        '</tr></thead><tbody>' + rows + '</tbody></table>'
      : WebKit.note(t.html('consoleHardwareTokens.oath.none'));
    const importForm = !c.write ? '' : WebKit.frame(
      '<h3>' + t.html('consoleHardwareTokens.oath.importHeading') + '</h3>' +
      WebKit.note(t.html('consoleHardwareTokens.oath.importLead')) +
      '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="import-pskc">' +
      '<div class="formrow"><label for="oath-pskc">' +
      t.html('consoleHardwareTokens.oath.file') + '</label>' +
      '<textarea id="oath-pskc" name="pskc" rows="8" cols="64" required ' +
      'placeholder="&lt;KeyContainer Version=&quot;1.0&quot; ...&gt;">' +
      '</textarea></div><div class="formrow">' +
      '<button type="button" class="secondary" ' +
      'data-load-file="oath-pskc-file">' +
      t.html('consoleHardwareTokens.oath.load') + '</button>' +
      '<input type="file" id="oath-pskc-file" hidden ' +
      'accept=".pskc,.xml,application/pskc+xml,text/xml" ' +
      'data-load-into="oath-pskc"></div>' +
      '<div class="formrow"><label for="oath-psk">' +
      t.html('consoleHardwareTokens.oath.preSharedKey') + '</label>' +
      '<input type="password" id="oath-psk" name="preSharedKey" size="40" ' +
      'maxlength="128" autocomplete="off"></div>' +
      '<div class="formrow"><label for="oath-password">' +
      t.html('consoleHardwareTokens.oath.password') + '</label>' +
      '<input type="password" id="oath-password" name="password" ' +
      'size="32" maxlength="1024" autocomplete="off"></div>' +
      '<div class="formrow"><label for="oath-maker">' +
      t.html('consoleHardwareTokens.oath.makerIfNone') + '</label>' +
      '<input type="text" id="oath-maker" name="manufacturer" size="32" ' +
      'maxlength="128"></div>' +
      '<div class="formrow"><button type="submit">' +
      t.html('consoleHardwareTokens.oath.import') + '</button></div>' +
      '</form>');
    return WebKit.frame(filters + (o.capped
      ? WebKit.note(t.html('consoleHardwareTokens.capped')) : '') +
      nav.head + table + nav.foot +
      WebKit.note(t.html('consoleHardwareTokens.oath.what'))) + importForm;
  }

  /**
   * The PIV enrolment form; with `user`, for that person alone (#2052).
   *
   * @param t - the translator
   * @param v - the view (its `piv` rules)
   * @param c - the render context
   * @param user - optional; the person the form is fixed to
   * @returns the HTML
   */
  static enrolForm(t: Json, v: Json, c: Json, user?: string): string {
    const esc = WebKit.esc;
    const rules = v.piv || { profiles: [] };
    if (!(rules.profiles || []).length) {
      return WebKit.note(t.html('consoleHardwareTokens.enrolNone'));
    }
    if (!c.write) {
      return WebKit.note(t.html('consoleHardwareTokens.enrolWhat'));
    }
    return WebKit.note(t.html('consoleHardwareTokens.enrolWhat')) +
      '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="enrol-piv">' +
      '<div class="formrow">' + (user
        ? '<input type="hidden" name="username" value="' + esc(user) + '">'
        : '<label for="hwt-user">' +
          t.html('consoleHardwareTokens.enrolUser') + '</label>' +
          '<input type="text" id="hwt-user" name="username" ' +
          'maxlength="256">') +
      '<label for="hwt-profile">' +
      t.html('consoleHardwareTokens.enrolProfile') + '</label>' +
      '<select id="hwt-profile" name="profile">' +
      rules.profiles.map(function (p: string): string {
        return '<option value="' + esc(p) + '">' + esc(p) + '</option>';
      }).join('') + '</select></div>' +
      '<label for="hwt-csr">' + t.html('consoleHardwareTokens.enrolCsr') +
      '</label><textarea id="hwt-csr" name="csr" rows="6"></textarea>' +
      '<label for="hwt-attest">' +
      t.html('consoleHardwareTokens.enrolAttestation') + '</label>' +
      '<textarea id="hwt-attest" name="attestationCertificate" rows="6">' +
      '</textarea><label for="hwt-f9">' +
      t.html('consoleHardwareTokens.enrolIssuer') + '</label>' +
      '<textarea id="hwt-f9" name="attestationIssuer" rows="6"></textarea>' +
      WebKit.note(t.html(rules.requireAttestation
        ? 'consoleHardwareTokens.enrolRequired'
        : 'consoleHardwareTokens.enrolOptional')) +
      '<button type="submit">' + t.html('consoleHardwareTokens.enrolButton') +
      '</button></form>';
  }

  /**
   * A person's escrowed keys, when the search names a person (#1955 P2).
   *
   * @param t - the translator
   * @param v - the view
   * @param c - the render context
   * @returns the HTML
   */
  static escrowList(t: Json, v: Json, c: Json): string {
    const esc = WebKit.esc;
    const rows: Json[] = v.escrowed || [];
    const lead = WebKit.note(t.html((v.piv && v.piv.keyEscrow)
      ? 'consoleHardwareTokens.escrowWhat'
      : 'consoleHardwareTokens.escrowOff'));
    if (!v.q) {
      return lead + WebKit.note(t.html('consoleHardwareTokens.escrowSearch'));
    }
    if (!rows.length) {
      return lead + WebKit.note(t.html('consoleHardwareTokens.escrowNone',
                                       { who: v.q }));
    }
    return lead + '<table class="grid"><thead><tr><th>' +
      t.html('consoleHardwareTokens.escrowSerial') + '</th><th>' +
      t.html('consoleHardwareTokens.escrowSubject') + '</th><th>' +
      t.html('consoleHardwareTokens.escrowExpires') + '</th><th></th></tr>' +
      '</thead><tbody>' + rows.map(function (r: Json): string {
        return '<tr><td><code>' + esc(r.serialHex) + '</code></td><td>' +
          esc(r.subject) + '</td><td>' + esc(r.notAfter) +
          (r.revoked ? ' <strong>' +
            t.html('consoleHardwareTokens.retired') + '</strong>' : '') +
          '</td><td>' + (c.write ? '<form method="post" action="' + PAGE +
            '" class="inline"><input type="hidden" name="action" ' +
            'value="recover-key"><input type="hidden" name="username" ' +
            'value="' + esc(v.q) + '"><input type="hidden" name="serial" ' +
            'value="' + esc(r.serialHex) + '"><button type="submit">' +
            t.html('consoleHardwareTokens.escrowRecover') +
            '</button></form>' : '') + '</td></tr>';
      }).join('') + '</tbody></table>';
  }
  // ---------------------------------------------------------------------
  // A PERSON'S SUB-TABS ON DIRECTORY → USERS (#2052, rcbj 2026-11-23: "I
  // also want it to be a tab on individual user objects. Reuse the code for
  // these pages."). Each is drawn by the functions above with the person
  // fixed — the same table, the same lists, the same forms — from the
  // answers the users drill composes: `GET /admin-api/hardware-tokens` with
  // `q` the person, and `GET /admin-api/hardware-tokens/oath` with `q` the
  // person. Every form posts to `/admin/hardware-tokens`, so it reaches the
  // same operation as the central page (rule 7), and the runtime returns to
  // the sub-tab it was sent from. A search names a person or a serial, so
  // each list keeps the person's own rows only.
  // ---------------------------------------------------------------------

  /**
   * Whether a composed answer can be drawn: a refusal is said in a note.
   *
   * @param t - the translator
   * @param v - the composed answer
   * @returns the note when it cannot, else an empty string
   */
  static refusedNote(t: Json, v: Json): string {
    if (v && v.ok !== false && !v.error) {
      return '';
    }
    return WebKit.note(t.html('consoleHardwareTokens.person.unavailable'));
  }

  /**
   * The person's view: the composed answer with the search fixed to them.
   *
   * @param v - the composed answer
   * @param user - the person
   * @returns the view
   */
  static personView(v: Json, user: string): Json {
    const out = Object.assign({}, v || {}, { q: user });
    out.tokens = ((v && v.tokens) || []).filter(function (r: Json) {
      return r.holder === user || (r.credentials || []).some(
        function (one: Json): boolean { return one.holder === user; });
    });
    return out;
  }

  /**
   * The Hardware tokens sub-tab: the person's tokens, with Report lost.
   *
   * @param t - the translator
   * @param v - `GET /admin-api/hardware-tokens?q=<person>`'s answer
   * @param c - the render context
   * @param user - the person
   * @returns the HTML
   */
  static personTokens(t: Json, v: Json, c: Json, user: string): string {
    const refused = HardwareTokensPage.refusedNote(t, v);
    if (refused) {
      return WebKit.frame(refused);
    }
    const mine = HardwareTokensPage.personView(v, user);
    return WebKit.frame(WebKit.note(
      t.html('consoleHardwareTokens.lead'),
      t.text('consoleHardwareTokens.whatThisIs')) +
      HardwareTokensPage.tokensTable(t, mine.tokens, c) +
      WebKit.note(t.html('consoleHardwareTokens.lostWhat')) +
      HardwareTokensPage.centralLink(t));
  }

  /**
   * The OATH tokens sub-tab: the tokens assigned to the person, an Assign
   * by key, and their one-time code token from the users answer.
   *
   * @param t - the translator
   * @param o - `GET /admin-api/hardware-tokens/oath?q=<person>`'s answer
   * @param c - the render context
   * @param user - the person
   * @param enrolled - the person's one-time code token, drawn by the users
   *   page (`mfaSection()`'s `hotp`), with its Clear
   * @returns the HTML
   */
  static personOath(t: Json, o: Json, c: Json, user: string,
                    enrolled: string): string {
    const esc = WebKit.esc;
    const refused = HardwareTokensPage.refusedNote(t, o);
    const rows: Json[] = refused ? [] : ((o && o.tokens) || []).filter(
      function (r: Json): boolean { return r.holder === user; });
    const list = rows.length
      ? '<table class="grid"><thead><tr><th>' +
        t.html('consoleHardwareTokens.thToken') + '</th><th>' +
        t.html('consoleHardwareTokens.oath.thKind') + '</th><th>' +
        t.html('consoleHardwareTokens.thStatus') + '</th></tr></thead>' +
        '<tbody>' + rows.map(function (r: Json): string {
          return '<tr><td>' + esc(r.model || r.vendor) + '<br><small><code>' +
            esc(r.key) + '</code></small></td><td><code>' + esc(r.kind) +
            '</code> ' + esc(String(r.digits)) + ' ' +
            t.html('consoleHardwareTokens.oath.digits') + '</td><td>' +
            esc(r.status) + '</td></tr>';
        }).join('') + '</tbody></table>'
      : WebKit.note(t.html('consoleHardwareTokens.person.noOath'));
    const assign = c.write
      ? '<form method="post" action="' + PAGE + '" class="inline">' +
        '<input type="hidden" name="action" value="assign-oath">' +
        '<input type="hidden" name="username" value="' + esc(user) + '">' +
        '<input type="text" name="key" size="24" maxlength="256" required ' +
        'aria-label="' + esc(t.text('consoleHardwareTokens.person.tokenKey')) +
        '" placeholder="' +
        esc(t.text('consoleHardwareTokens.person.tokenKey')) + '">' +
        '<button type="submit">' +
        t.html('consoleHardwareTokens.oath.assign') + '</button></form>'
      : '';
    return WebKit.frame((refused || list) + assign +
      WebKit.note(t.html('consoleHardwareTokens.oath.what')) +
      HardwareTokensPage.centralLink(t)) + (enrolled ? WebKit.frame(enrolled)
                                                    : '');
  }

  /**
   * The YubiKey OTP sub-tab: the imported YubiKey OTPs on the person's
   * entry (#2071, `GET /admin-api/hardware-tokens/yubiotp?q=<person>`, read
   * off the entry, the master copy), assign an imported YubiKey by serial,
   * and the person's YubiKey OTP from the users answer.
   *
   * @param t - the translator
   * @param y - `GET /admin-api/hardware-tokens/yubiotp?q=<person>`'s answer
   * @param c - the render context
   * @param user - the person
   * @param enrolled - the person's YubiKey OTP, drawn by the users page
   *   (`mfaSection()`'s `yubi`), with its Clear
   * @returns the HTML
   */
  static personYubi(t: Json, y: Json, c: Json, user: string,
                    enrolled: string): string {
    const esc = WebKit.esc;
    const refused = HardwareTokensPage.refusedNote(t, y);
    const rows: Json[] = refused ? [] : ((y && y.tokens) || []).filter(
      function (r: Json): boolean { return r.holder === user; });
    const list = refused || (rows.length
      ? HardwareTokensPage.yubiTable(t, rows, c, false)
      : WebKit.note(t.html('consoleHardwareTokens.person.noYubiTokens')));
    const assign = c.write
      ? '<form method="post" action="' + PAGE + '">' +
        '<input type="hidden" name="action" value="assign-yubiotp">' +
        '<input type="hidden" name="username" value="' + esc(user) + '">' +
        '<div class="formrow"><label for="hwt-yubi-serial">' +
        t.html('consoleHardwareTokens.person.yubiSerial') + '</label>' +
        '<input type="text" id="hwt-yubi-serial" name="serial" size="12" ' +
        'maxlength="16" required><label for="hwt-yubi-otp">' +
        t.html('consoleHardwareTokens.person.yubiOtp') + '</label>' +
        '<input type="text" id="hwt-yubi-otp" name="otp" size="48" ' +
        'maxlength="64" autocomplete="off"><button type="submit">' +
        t.html('consoleHardwareTokens.oath.assign') + '</button></div></form>'
      : '';
    return (enrolled ? WebKit.frame(enrolled) : WebKit.frame(
      WebKit.note(t.html('consoleHardwareTokens.person.noYubi')))) +
      WebKit.frame(list + WebKit.note(
        t.html('consoleHardwareTokens.person.yubiWhat')) + assign +
        HardwareTokensPage.centralLink(t));
  }

  /**
   * The PIV sub-tab: the enrolment form fixed to the person, and their
   * escrowed keys with Recover key.
   *
   * @param t - the translator
   * @param v - `GET /admin-api/hardware-tokens?q=<person>`'s answer
   * @param c - the render context
   * @param user - the person
   * @returns the HTML
   */
  static personPiv(t: Json, v: Json, c: Json, user: string): string {
    const refused = HardwareTokensPage.refusedNote(t, v);
    if (refused) {
      return WebKit.frame(refused);
    }
    const mine = HardwareTokensPage.personView(v, user);
    return WebKit.frame(HardwareTokensPage.enrolForm(t, mine, c, user)) +
      WebKit.frame(HardwareTokensPage.escrowList(t, mine, c));
  }

  /**
   * The SSH user certificates sub-tab: the person's certificates, each
   * revocable.
   *
   * @param t - the translator
   * @param v - `GET /admin-api/hardware-tokens?q=<person>`'s answer
   * @param c - the render context
   * @param user - the person
   * @returns the HTML
   */
  static personSsh(t: Json, v: Json, c: Json, user: string): string {
    const refused = HardwareTokensPage.refusedNote(t, v);
    if (refused) {
      return WebKit.frame(refused);
    }
    // #2071: the Issue form, fixed to the person, where the note that
    // only the person could issue one stood.
    return WebKit.frame(HardwareTokensPage.sshList(t,
      HardwareTokensPage.personView(v, user), c)) +
      HardwareTokensPage.sshIssueForm(t, c, user);
  }

  /**
   * The link from a person's sub-tab to the central page.
   *
   * @param t - the translator
   * @returns the HTML
   */
  static centralLink(t: Json): string {
    return '<p class="sub"><a href="' + PAGE + '">' +
      t.html('consoleHardwareTokens.person.central') + '</a></p>';
  }
}

export = HardwareTokensPage;
