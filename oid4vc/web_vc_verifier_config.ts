// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_vc_verifier_config.ts
//
// ---------------------------------------------------------------------------
// PROTOCOLS → OPENID4VP VERIFIER REQUEST, DRAWN FROM ITS VIEW ALONE (#446,
// 2026-10-05).
//
// Draws the Verifier request from the answer of `GET
// /admin-api/verifier-request`: which claims the mock Verifier asks for, in
// which format, and the DCQL query it builds — and, since #587, the Start a
// verification form, which posts to `POST /admin-api/verifications/start`
// (its `mirrors` names this tab), and the verifications still open with
// what each decided, the view's `recentVerifications`.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// It was drawn inside the route of `/admin/vc-verifier-config` in
// `admin-ui/admin.ts`, which still draws the page until the console's cutover
// by calling this with its view passed through JSON.
// ---------------------------------------------------------------------------

import kit = require('../admin-ui/web_kit');
import WebQr = require('../common/web_qr');

type Json = any;

/**
 * Draws the Verifier request from the answer of `GET
 * /admin-api/verifier-request`: which claims the mock Verifier asks for, in
 * which format, and the DCQL query it builds.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class VcVerifierConfigPage {
  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer of the page's management API operation
   * @param started - optional; the verification the Start form just began
   *   (`state.verifierStart`, `WebAnswers.redraw()`), drawn as the hand-off
   *   panel under the form
   * @returns the body as HTML
   */
  static body(ctx, json, started = null) {
    // THE WORDS ARE THE CATALOG'S (#539): `consoleVcVerifierConfig`, whose
    // English is exactly what this page drew before. Prose that names a path
    // as a link is split at the link, because a message carries no element
    // with an attribute.
    const t = ctx.t;
    const format = json.format;
    const requested = json.requested;
    const query = json.dcqlQuery;

    // A verification starts from this tab or `POST /admin-api/
    // verifications/start` (#587) — the demonstration's bar door, which this
    // sentence linked in a development realm, left for the development
    // companion on #594.
    const inner = kit.note(t.html('consoleVcVerifierConfig.intro1') +
      '<code>POST /admin-api/verifications/start</code>' +
      t.html('consoleVcVerifierConfig.intro2')) +

      kit.note(t.html('consoleVcVerifierConfig.catalogue1') + '<a ' +
      'href="/admin/vc">/admin/vc</a>' +
      t.html('consoleVcVerifierConfig.catalogue2')) +

      kit.warn(t.html('consoleVcVerifierConfig.asks1') +
      '<a href="/admin/oid4vp">OpenID4VP</a>' +
      t.html('consoleVcVerifierConfig.asks2') +
      '<a href="/admin/vc">/admin/vc</a>' +
      t.html('consoleVcVerifierConfig.asks3')) +

      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): each section,
      // its heading inside.
      kit.frame('<h2>' + t.html('consoleVcVerifierConfig.hClaims') +
      '</h2>' +
      (requested.length
        ? kit.note(t.html('consoleVcVerifierConfig.askingFor',
                          { n: requested.length }) +
                    kit.codeList(requested) +
                    '.')
        : kit.warn(t.html('consoleVcVerifierConfig.noClaim'))) +
      VcVerifierConfigPage.vpClaimsSection(json, t)) +

      kit.frame('<h2>' + t.html('consoleVcVerifierConfig.hFormats') +
      '</h2>' +
      VcVerifierConfigPage.vpFormatsSection(json, t)) +

      kit.frame('<h2>' + t.html('consoleVcVerifierConfig.hQuery') + '</h2>' +
      kit.note(t.html('consoleVcVerifierConfig.queryNote')) +
      '<textarea readonly spellcheck="false">' +
      kit.esc(JSON.stringify(query, null, 2)) + '</textarea>') +

      kit.frame('<h2>' + t.html('consoleVcVerifierConfig.hStart') + '</h2>' +
      VcVerifierConfigPage.startSection(json, t) +
      VcVerifierConfigPage.handoffSection(started, t)) +
      kit.frame('<h2>' + t.html('consoleVcVerifierConfig.hOpen') + '</h2>' +
      VcVerifierConfigPage.openSection(json.recentVerifications, t)) +

      kit.frame('<h2>' +
      t.html('consoleVcVerifierConfig.hNotChange') + '</h2>' +
      kit.note(t.html('consoleVcVerifierConfig.notChange1') + '<a ' +
      'href="/admin/vc">/admin/vc</a>' +
      t.html('consoleVcVerifierConfig.notChange2')));

    return inner;
  }

  /**
   * Draws the Verifier's claim selection form, the extra claims, the note on
   * claims dropped from an ldp_vc query, and the add and defaults forms.
   *
   * A saved selection applies to the next Authorization Request, not to one
   * already in flight.
   *
   * @param json - the page's view (`vpConfigJson()`)
   * @param t - the page's translator (#539)
   * @returns the forms and notes as HTML
   */
  static vpClaimsSection(json, t) {
    const format = json.format;
    const rows = json.catalogue.map(function (
        row) {
      return VcVerifierConfigPage.vpClaimRow(row, format, t);
    }).join('');
    const omitted = format === 'ldp_vc' ? json.ldpOmitted : [];
    return '<form method="post" action="/admin/vc-verifier-config"><input ' +
      'type="hidden" name="action" value="select"><table><tr><th>' +
      t.html('consoleVcVerifierConfig.thAsk') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thClaim') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thLabel') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thLdap') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thPath', { format: format }) +
      '</th><th>' + t.html('consoleVcVerifierConfig.thLdpTerm') + '</th>' +
      '<th>' + t.html('consoleVcVerifierConfig.thIssuedNow') + '</th></tr>' +
      rows + '</table>' +
      VcVerifierConfigPage.vpExtraRows(format, json.extras, t) +
      '<div class="formrow"><button>' +
      t.html('consoleVcVerifierConfig.save') + '</button>' +
      kit.note(t.html('consoleVcVerifierConfig.nextRequest')) +
      '</div></form>' +
      // The list of names is markup, so it stays in code; the verb agrees
      // with how many there are through the message's plural.
      (omitted.length
        ? kit.note('<strong>' + kit.codeList(omitted) + '</strong> ' +
          t.html('consoleVcVerifierConfig.ldpOmitted',
                 { n: omitted.length }))
        : '') +
      '<div class="formrow"><form method="post" ' +
      'action="/admin/vc-verifier-config" class="inline"><input ' +
      'type="hidden" name="action" value="add"><label for="claim">' +
      t.html('consoleVcVerifierConfig.alsoAsk') + '</label><input ' +
      'type="text" ' +
      'id="claim" name="claim" size="24" ' +
      'placeholder="drivers_licence_number"><button ' +
      'class="secondary">' + t.html('consoleVcVerifierConfig.add') +
      '</button></form> <form method="post" ' +
      'action="/admin/vc-verifier-config" class="inline"><input ' +
      'type="hidden" name="action" value="defaults"><button ' +
      'class="secondary">' + t.html('consoleVcVerifierConfig.backToStart') +
      '</button></form></div>';
  }

  // THE VERIFICATION JUST STARTED, HANDED TO A WALLET: the answer of `POST
  // /admin-api/verifications/start` carried `state`, `requestUri` (the
  // openid4vp:// URI a cross-device QR code carries) and `walletUrl`, and
  // until this panel the console showed them only inside one sentence. The
  // QR code is drawn in the browser by `common/web_qr.ts`, the portal's
  // encoder; the URI sits in a read-only field with the console's Copy
  // button, which selects the field when the browser refuses to copy; the
  // wallet URL is a link for a wallet on this device. Every value is the
  // answer's and is escaped; nothing here runs a script of its own.
  /**
   * Draws the hand-off panel for the verification the Start form began.
   *
   * @param started - `state.verifierStart` (`WebAnswers.redraw()`), or
   *   nothing, when the panel is not drawn
   * @param t - the page's translator (#539)
   * @returns the panel as HTML, or '' when nothing was started
   */
  static handoffSection(started, t) {
    if (!started || !started.requestUri) {
      return '';
    }
    const uri = String(started.requestUri);
    let qr = '';
    try {
      qr = WebQr.svg(uri, { id: 'vp-handoff-qr', pixels: 240,
        label: t.text('consoleVcVerifierConfig.handoffQrLabel') });
    } catch (e) {
      // A URI TOO LONG FOR ANY QR CODE: the field and the link below still
      // carry it, so the panel says so instead of drawing nothing.
      qr = '<p class="err">' +
        t.html('consoleVcVerifierConfig.handoffNoQr') + '</p>';
    }
    // The wallet URL is a link only under a scheme a wallet answers on
    // (https, openid4vp://, haip-vp://, ...), never one a browser runs.
    const given = started.walletUrl ? String(started.walletUrl) : '';
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(given);
    const wallet = scheme &&
      !/^(javascript|data|vbscript|file|blob)$/i.test(scheme[1]) ? given : '';
    return '<div class="vp-handoff" id="vp-handoff">' +
      '<h3>' + t.html('consoleVcVerifierConfig.handoffHeading') + '</h3>' +
      kit.note(t.html('consoleVcVerifierConfig.handoffNote')) +
      '<div class="qr">' + qr + '</div>' +
      '<div class="formrow"><label for="vp-handoff-uri">' +
      t.html('consoleVcVerifierConfig.handoffUriLabel') + '</label> ' +
      '<input type="text" id="vp-handoff-uri" readonly size="60" ' +
      'value="' + kit.esc(uri) + '">' +
      kit.copyButton(uri, t, { id: 'vp-handoff-copy',
                               select: 'vp-handoff-uri' }) +
      '</div>' +
      (wallet
        ? '<p><a id="vp-handoff-wallet" href="' + kit.esc(wallet) + '">' +
          t.html('consoleVcVerifierConfig.handoffWalletLink') + '</a></p>'
        : '') +
      '<p>' + t.html('consoleVcVerifierConfig.handoffState') +
      ' <code id="vp-handoff-state">' + kit.esc(started.state || '') +
      '</code></p>' +
      kit.note(t.html('consoleVcVerifierConfig.handoffOutcome')) +
      '</div>';
  }

  // START A VERIFICATION (#587): one form with a menu per thing a start may
  // name (the demonstration's `/oid4vp/start` links named the same, until
  // #594). It posts to
  // this tab, which the runtime resolves to `POST
  // /admin-api/verifications/start` through that operation's `mirrors`; its
  // answer's `message` is what the strip then shows, and the tab is drawn
  // again with the hand-off panel under the form (`handoffSection()`),
  // whose QR code, URI and Copy button a person can act on. Every menu but
  // the format's
  // opens on "the Verifier's default", an EMPTY value the start reads as
  // absent, so
  // pressing Start with nothing chosen asks for the defaults.
  /**
   * Draws the Start a verification form, its menus read off the view's
   * `startChoices`.
   *
   * @param json - the page's view (`vpConfigJson()`)
   * @param t - the page's translator (#539)
   * @returns the form as HTML
   */
  static startSection(json, t) {
    const choices = json.startChoices || {};
    const menu = function (name, label, values, selected) {
      const id = 'vp-start-' + name.replace(/_/g, '-');
      return '<label for="' + id + '">' + label + '</label> <select id="' +
        id + '" name="' + name + '">' +
        (selected === null
          ? '<option value="">' +
            t.html('consoleVcVerifierConfig.optDefault') + '</option>'
          : '') +
        (values || []).map(function (value) {
          return '<option value="' + kit.esc(value) + '"' +
            (value === selected ? ' selected' : '') + '>' + kit.esc(value) +
            '</option>';
        }).join('') + '</select> ';
    };
    return kit.note(t.html('consoleVcVerifierConfig.startNote')) +
      '<form method="post" action="/admin/vc-verifier-config"><input ' +
      'type="hidden" name="action" value="start"><div class="formrow">' +
      menu('format', t.html('consoleVcVerifierConfig.lFormat'),
           choices.format, json.format) +
      menu('by', t.html('consoleVcVerifierConfig.lBy'), choices.by, null) +
      menu('client_id_prefix', t.html('consoleVcVerifierConfig.lPrefix'),
           choices.client_id_prefix, null) +
      '</div><div class="formrow">' +
      menu('response_type', t.html('consoleVcVerifierConfig.lResponseType'),
           choices.response_type, null) +
      menu('response_mode', t.html('consoleVcVerifierConfig.lResponseMode'),
           choices.response_mode, null) +
      menu('mode', t.html('consoleVcVerifierConfig.lMode'), choices.mode,
           null) +
      '</div><div class="formrow"><button>' +
      t.html('consoleVcVerifierConfig.startButton') + '</button></div>' +
      '</form>';
  }

  // THE VERIFICATIONS STILL OPEN (#587), newest first: what each asked and
  // what it decided. A row names the disclosed claims and the failed checks
  // and never a value; one verdict whole is `GET
  // /admin-api/verifications?state=`.
  /**
   * Draws the open verifications and their outcomes.
   *
   * @param list - the view's `recentVerifications`
   * @param t - the page's translator (#539)
   * @returns the table or a note, as HTML
   */
  static openSection(list, t) {
    const rows = (list && list.verifications) || [];
    if (!rows.length) {
      return kit.note(t.html('consoleVcVerifierConfig.noOpen'));
    }
    return kit.note(t.html('consoleVcVerifierConfig.openCount',
                           { shown: rows.length, total: list.total })) +
      '<table><tr><th>' + t.html('consoleVcVerifierConfig.thState') +
      '</th><th>' + t.html('consoleVcVerifierConfig.thAsked') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thExpires') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thOutcome') + '</th></tr>' +
      rows.map(function (row) {
        const outcome = !row.received
          ? '<span class="state-none">' +
            t.html('consoleVcVerifierConfig.waiting') + '</span>'
          : (row.ok
            ? '<span class="state-valid">' +
              t.html('consoleVcVerifierConfig.accepted') + '</span>'
            : '<span class="state-expired">' +
              t.html('consoleVcVerifierConfig.refused') + '</span>') +
            (row.claims.length ? '<br>' + kit.codeList(row.claims) : '') +
            (row.failedChecks.length
              ? '<br>' + kit.codeList(row.failedChecks) : '') +
            (row.error ? '<br><code>' + kit.esc(row.error) + '</code>' : '');
        return '<tr><td><code>' + kit.esc(row.state) + '</code></td><td>' +
          '<code>' + kit.esc(row.format || row.responseType) + '</code> ' +
          (row.byReference
            ? t.html('consoleVcVerifierConfig.byReference')
            : t.html('consoleVcVerifierConfig.byValue')) +
          (row.requested.length ? '<br>' + kit.codeList(row.requested) : '') +
          '</td><td>' + kit.esc(row.expiresAt) + '</td><td>' + outcome +
          '</td></tr>';
      }).join('') + '</table>';
  }

  // The credential types a wallet may submit, and which one an unqualified
  // request asks for. One request is for ONE of them: a presentation cannot
  // convert between formats, so a wallet holding a jwt_vc_json credential has
  // nothing to answer a dc+sd-jwt query with — and the honest outcome is that
  // it says so rather than that this page pretends the choice does not matter.
  /**
   * Draws the form that chooses which credential format an unqualified
   * presentation request asks for, with what each format is.
   *
   * @param json - the page's view (`vpConfigJson()`)
   * @param t - the page's translator (#539)
   * @returns the form and notes as HTML
   */
  static vpFormatsSection(json, t) {
    const format = json.format;
    const rows = json.formats.map(function (item) {
      const configs = item.configurations.map(function (id) {
        return '<code>' + kit.esc(id) + '</code>';
      }).join('<br>');
      return '<tr><td><input type="radio" name="format" value="' +
             kit.esc(item.id) +
        '"' +
        (item.id === format ? ' checked' : '') + '></td>' +
        '<td><code>' + kit.esc(item.id) + '</code><br>' +
        kit.esc(item.label) + '</td>' +
        '<td><code>' + kit.esc(item.identifiedBy) + '</code><br><code>' +
        kit.esc(item.identifierText) + '</code></td>' +
        '<td>' + kit.esc(item.selectiveDisclosure) + '</td>' +
        '<td>' + kit.esc(item.holderBinding) + '</td>' +
        '<td>' + configs + '</td></tr>';
    }).join('');
    return '<form method="post" action="/admin/vc-verifier-config"><input ' +
      'type="hidden" name="action" ' +
      'value="format"><table><tr><th>' +
      t.html('consoleVcVerifierConfig.thDefault') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thFormat') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thIdentifiedBy') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thSelective') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thHolderBinding') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thIssuedAs') + '</th></tr>' +
      rows + '</table>' +
      '<div class="formrow"><button>' +
      t.html('consoleVcVerifierConfig.askDefault') + '</button>' +
      kit.note(t.html('consoleVcVerifierConfig.defaultNote')) +
      '</div></form>' +
      // Each format's `what` is the view's prose, drawn as it comes.
      kit.note(json.formats.map(function (item) {
        return '<strong>' + kit.esc(item.id) + '</strong> — ' +
               kit.esc(item.what);
      }).join('<br><br>')) +
      kit.note(t.html('consoleVcVerifierConfig.notSettable'));
  }

  // One catalogue row. The DCQL path column is shown for the format the next
  // unqualified request will use, because a path is not a property of the
  // claim: the same claim is ["given_name"], ["credentialSubject","given_name"]
  // or ["credentialSubject","birthDate"] depending on what is being asked for,
  // and a column that picked one silently would be wrong two-thirds of the
  // time.
  /**
   * Draws one Verifier catalogue row: its checkbox, attributes, DCQL paths
   * for the format, ldp_vc terms and whether the issuer carries it.
   *
   * @param row - the requestable claim row
   * @param format - the credential format the DCQL paths are shown for
   * @param t - the page's translator (#539)
   * @returns the table row as HTML
   */
  static vpClaimRow(row, format, t) {
    // The catalogue row as the view carries it (#446).
    const on = row.requested;
    const paths = row.paths;
    const attributes = row.attributes.map(function (member) {
      return '<code>' + kit.esc(member.ldap) + '</code> <span ' +
        'class="state-none">(' +
             kit.esc(member.schema) + ')</span>';
    }).join('<br>');
    return '<tr><td><input type="checkbox" name="claim" value="' +
      kit.esc(row.claim) + '"' +
      (on ? ' checked' : '') + '></td>' +
      '<td><code>' + kit.esc(row.claim) + '</code>' +
      (row.nested ?
       '<br><span class="state-none">' +
       t.html('consoleVcVerifierConfig.oneObject',
              { n: row.attributes.length }) +
       '</span>' : '') + '</td>' +
      '<td>' + kit.esc(row.label) + '</td>' +
      '<td>' + attributes + '</td>' +
      '<td>' + (paths.length
        ? paths.map(function (path) {
          return '<code>' + kit.esc(JSON.stringify(path)) + '</code>';
        }).join('<br>')
        : '<span class="state-expired">' +
          t.html('consoleVcVerifierConfig.cannotAsk') + '</span>') +
          '</td><td>' +
          (row.ldpTerms.length ? kit.codeList(row.ldpTerms)
                                    : '<span class="state-none">—</span>') +
      '</td>' +
      VcVerifierConfigPage.vpIssuedCell(row.issued, t) + '</tr>';
  }

  // The claims being asked for that are NOT in the catalogue. Rendered as
  // ticked checkboxes in the same form rather than as a separate list with its
  // own Save, because a form that dropped them the moment somebody saved the
  // table above would silently undo a deliberate configuration.
  /**
   * Draws the claims asked for that are not in the catalogue, as ticked
   * checkboxes inside the selection form so a save keeps them.
   *
   * @param format - the credential format the DCQL paths are shown for
   * @param extras - the view's `extras`
   * @param t - the page's translator (#539)
   * @returns the heading, note and table as HTML, or an empty string
   */
  static vpExtraRows(format, extras, t) {
    if (!extras.length) {
      return '';
    }
    // A frame inside its section's (`secframe`, rcbj 2026-11-16).
    return kit.frame('<h3>' + t.html('consoleVcVerifierConfig.hExtras') +
      '</h3>' +
      kit.note(t.html('consoleVcVerifierConfig.extrasNote')) +
      '<table><tr><th>' + t.html('consoleVcVerifierConfig.thIn') +
      '</th><th>' + t.html('consoleVcVerifierConfig.thClaim') + '</th><th>' +
      t.html('consoleVcVerifierConfig.thPath', { format: format }) +
      '</th></tr>' +
      extras.map(function (row) {
        const paths = row.paths;
        return '<tr><td><input type="checkbox" name="claim" value="' +
          kit.esc(row.claim) + '" ' +
          'checked></td><td><code>' + kit.esc(row.claim) + '</code></td>' +
          '<td>' + paths.map(function (path) {
            return '<code>' + kit.esc(JSON.stringify(path)) + '</code>';
          }).join('<br>') + '</td></tr>';
      }).join('') + '</table>');
  }

  // Whether the ISSUER currently mints the claim this Verifier is asking for.
  // The two pages are separate settings on purpose (see the header), so the
  // disagreement is a state to report rather than one to prevent — and
  // reporting it is what stops "the wallet disclosed nothing" being
  // investigated as a wallet bug.
  /**
   * Draws the "Issued now" cell: whether this service's issuer currently
   * mints the claim the Verifier asks for, wholly, partly or not at all.
   *
   * @param carried - the catalogue row's `issued` (`carriedNow()`)
   * @param t - the page's translator (#539)
   * @returns the table cell as HTML
   */
  static vpIssuedCell(carried, t) {
    if (!carried.known) {
      return '<td><span class="state-none">' +
             t.html('consoleVcVerifierConfig.notIssued') + '</span></td>';
    }
    if (!carried.carried.length) {
      return '<td><span class="state-expired">' +
             t.html('consoleVcVerifierConfig.noNotSelected') +
             '<a href="/admin/vc">/admin/vc</a></span></td>';
    }
    if (carried.missing.length) {
      return '<td><span class="state-expired">' +
             t.html('consoleVcVerifierConfig.partly') +
             kit.codeList(carried.missing) +
             t.html('consoleVcVerifierConfig.partlyNotSelected') +
             '</span></td>';
    }
    return '<td><span class="state-valid">' +
           t.html('consoleVcVerifierConfig.yes') + '</span></td>';
  }
}

export = VcVerifierConfigPage;
