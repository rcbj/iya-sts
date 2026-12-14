// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_policies.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → POLICIES, DRAWN FROM ITS VIEW ALONE (#446, 2026-10-05).
//
// Draws Policies from the answer of `GET /admin-api/policies`: every kind of
// policy a realm holds — password, authentication and the others — each
// profile with its form.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// It was drawn inside the route of `/admin/policies` in `admin-ui/admin.ts`,
// which still draws the page until the console's cutover by calling this with
// its view passed through JSON.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');

type Json = any;

/**
 * Draws Policies from the answer of `GET /admin-api/policies`: every kind of
 * policy a realm holds — password, authentication and the others — each
 * profile with its form.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class PoliciesPage {
  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param view - the answer of the page's management API operation
   * @returns the body as HTML
   */
  static body(ctx, view) {
    const t = ctx.t;
    // The view's own paging, which is the same paging this recomputed
    // (#446): the page is drawn from the answer alone.
    const listedNav = kit.pageNavPair('/admin/policies',
                                       kit.pageParamsOf(ctx.query),
                                       view.paging);
    const kindLabel = {};
    view.kinds.forEach(function (kind) {
      kindLabel[kind.id] = kind.label;
    });

    const tiles = '<div class="tiles">' +
        kit.tile(view.kinds.length, t.text('consolePolicies.tile.kinds')) +
        kit.tile(view.paging.total, t.text('consolePolicies.tile.profiles')) +
        kit.tile(view.enforced ? t.text('consolePolicies.yes')
                                : t.text('consolePolicies.no'),
                  t.text('consolePolicies.tile.enforced')) +
      '</div>';

    // ONE TAB PER KIND OF POLICY (#540, rcbj 2026-10-09: "That page is
    // getting long and messy"), `kit.tabbedPanels()` as the application page
    // and Listeners have them, in `policy_kinds.ts`'s order, so a kind added
    // there gets its tab with nothing here. Each kind's `<h2 id>` stays inside
    // its panel: a panel is shown when anything in it is the `:target`, so
    // `/admin/policies#passkey` and every other page's link still land on the
    // right tab, and a Save keeps the address's fragment and comes back to
    // its own. The profile list is reference, so it is the last tab.
    const panels = view.kinds.map(function (kind) {
      let html;
      switch (kind.id) {
        case 'password':
          html = PoliciesPage.passwordPolicySection(view, t, view.state);
          break;
        case 'authn':
          html = PoliciesPage.authnPolicySection(view, t, view.state);
          break;
        case 'attributes':
          html = PoliciesPage.attributePolicySection(view, t, view.state);
          break;
        default:
          html = PoliciesPage.genericPolicySection(view, kind, t, view.state);
          break;
      }
      // EVERY SECTION OF EVERY TAB IS A FRAME (`secframe`, rcbj
      // 2026-11-16), as Key pairs' are: the kind's `<h2>` section here, and
      // each block under it a frame inside that, drawn by its section.
      return { id: 'tab-' + kind.id, label: kind.label,
               html: kit.frame(html) };
    });
    // EXPORT AND IMPORT (#1713): a tab of its own, beside the profile list,
    // since both act on every kind at once.
    panels.push({ id: 'tab-transfer',
      label: t.text('consolePolicies.transfer.tab'),
      html: kit.frame(PoliciesPage.transferSection(view, t)) });
    panels.push({ id: 'tab-profiles',
      label: t.text('consolePolicies.profiles.tab'),
      html: kit.frame('<h2 id="profiles">' +
      t.html('consolePolicies.profiles.heading') + '</h2>' +
      kit.note(t.html('consolePolicies.profiles.note')) +
      listedNav.head +
      '<table><tr><th>' + t.html('consolePolicies.profiles.kind') +
      '</th><th>' + t.html('consolePolicies.profiles.profile') + '</th><th>' +
      t.html('consolePolicies.profiles.storedAt') + '</th>' +
      '<th>' + t.html('consolePolicies.profiles.problems') + '</th>' +
      '<th></th></tr>' +
      view.profiles.map(function (row) {
        return '<tr><td>' + kit.esc(kindLabel[row.kind] || row.kind) +
          '</td><td><a href="#' + kit.esc(row.kind) + '">' +
          kit.esc(row.name) + '</a></td><td>' +
          (row.stored ? '<code>' + kit.esc(row.dn) + '</code>'
            : row.inherited
              ? t.html('consolePolicies.profiles.inherited', { dn: row.dn })
              : '<span class="state-none">' +
                t.html('consolePolicies.profiles.notStored') + '</span>') +
          '</td><td>' + kit.esc(String(row.problems.length)) + '</td><td>' +
          // ONE POLICY, EXPORTED (rcbj 2026-11-14): only what this realm
          // stores is its own to export.
          (row.stored ? PoliciesPage.exportOneForm(row.kind, row.name, t)
                      : '') + '</td></tr>';
      }).join('') + '</table>' +
      listedNav.foot +

      kit.note(t.html('consolePolicies.profiles.json') +
      view.actions.map(function (action) {
        return '<code>POST /admin-api/policies/' + kit.esc(action) +
               '</code>';
      }).join(', ') + '.')) });

    // The links are markup a message cannot carry (#539): the words around
    // them are messages, spaces and punctuation included.
    // METADATA FIRST (2026-10-12): the tiles and the lead are a tab of their
    // own ahead of the kinds, as on every Protocols and Directory page drawn
    // as tabs.
    const metadata = tiles +

      kit.frame(kit.note(t.html('consolePolicies.lead') +
      view.kinds.map(function (kind) {
        return '<a href="#' + kit.esc(kind.id) + '">' +
          kit.esc(kind.label) + '</a> (<code>' +
          kit.esc(kind.container) + '</code>)';
      }).join(', ') + t.html('consolePolicies.notXacml') +
      '<a href="/admin/xacml/policies">' +
      t.html('consolePolicies.notXacmlLink') + '</a>' +
      t.html('consolePolicies.notXacmlEnd')));

    // NOT A SECURITY ADMINISTRATOR (#645): every policy is still drawn, and
    // the page says above every tab that a Save will be refused — the
    // management API decides (`common/security_operations.ts`); this only
    // says so before the click.
    return (ctx.security ? ''
      : kit.warn(t.html('consolePolicies.securityOnly'))) +
      kit.tabbedPanels('policytabs', [
      { id: 'policies-tab-metadata',
        label: t.text('consoleProtocolSettings.metadataHeading'),
        html: metadata }
    ].concat(panels));
  }

  /**
   * Draws the Export and import tab (#1713): the Export button, the box an
   * export is pasted into, and — once one was checked — who signed it, its
   * chain and the verdict, with the question to trust another realm's
   * signer before anything is written.
   *
   * @param view - the policies view; `view.state.transfer` holds the last
   *   inspection and the document it was about (`WebAnswers.redraw()`)
   * @param t - the page's translator (#539)
   * @returns the tab as HTML
   */
  static transferSection(view, t) {
    const state = (view.state && view.state.transfer) || null;
    const seen = state ? (state.inspection || {}) : null;
    const pasted = state ? String(state.document || '') : '';
    const hidden = function (name, value) {
      return '<input type="hidden" name="' + kit.esc(name) + '" value="' +
        kit.esc(value) + '">';
    };
    // THE EXPORT, AND WHAT IT CARRIES (rcbj 2026-11-14): every policy this
    // realm stores as a box, none ticked; ticked ones are carried alone, and
    // with none ticked the export is everything, as it always was.
    const exportable = (view.transfer && Array.isArray(view.transfer.policies))
      ? view.transfer.policies : [];
    const exportList = exportable.length
      ? '<p>' + t.html('consolePolicies.transfer.selectNote') + '</p>' +
        PoliciesPage.policyChecklist(exportable, false, t)
      : '';
    const exportForm = '<form method="post" action="/admin/policies">' +
      hidden('action', 'export') + exportList +
      '<p><button>' + t.html('consolePolicies.transfer.export') +
      '</button></p></form>';
    // EACH BLOCK UNDER THE TAB'S `<h2>` IS A FRAME (`secframe`, rcbj
    // 2026-11-16); `body()` frames the section itself.
    const importForm = kit.frame('<h3 id="transfer-import">' +
      t.html('consolePolicies.transfer.importHeading') + '</h3>' +
      kit.note(t.html('consolePolicies.transfer.importNote')) +
      '<form method="post" action="/admin/policies">' +
      hidden('action', 'inspect') +
      '<p><label for="transfer-document">' +
      t.html('consolePolicies.transfer.documentLabel') + '</label><br>' +
      '<textarea id="transfer-document" name="document" rows="8" ' +
      'cols="80" spellcheck="false">' + kit.esc(pasted) + '</textarea></p>' +
      '<p><button>' + t.html('consolePolicies.transfer.inspect') +
      '</button> <button name="action" value="import" class="secondary">' +
      t.html('consolePolicies.transfer.import') + '</button></p></form>');
    let result = '';
    if (seen && seen.chain) {
      const origin = String(seen.origin || '');
      const verdict = seen.verdict || {};
      const lead = origin === 'own'
        ? t.html('consolePolicies.transfer.origin.own')
        : origin === 'trusted'
          ? t.html('consolePolicies.transfer.origin.trusted')
          : t.html('consolePolicies.transfer.origin.foreign',
                   { realm: String(seen.realm || '') });
      const facts = '<table>' +
        '<tr><th>' + t.html('consolePolicies.transfer.realm') +
        '</th><td><code>' + kit.esc(seen.realm) + '</code> ' +
        kit.esc(seen.realmDomain || '') + '</td></tr>' +
        '<tr><th>' + t.html('consolePolicies.transfer.exportedAt') +
        '</th><td>' + kit.esc(seen.exportedAt) + '</td></tr>' +
        '<tr><th>' + t.html('consolePolicies.transfer.exportedBy') +
        '</th><td>' + kit.esc(seen.exportedBy || '') + '</td></tr>' +
        '<tr><th>' + t.html('consolePolicies.transfer.kinds') +
        '</th><td>' + (seen.kinds || []).map(function (kind) {
          return '<code>' + kit.esc(kind.id) + '</code>: ' +
            kit.esc((kind.profiles || []).concat(kind.named || [])
              .join(', ') || '—');
        }).join('<br>') + '</td></tr></table>';
      const chain = '<table><tr><th>' +
        t.html('consolePolicies.transfer.subject') + '</th><th>' +
        t.html('consolePolicies.transfer.fingerprint') + '</th></tr>' +
        seen.chain.map(function (one) {
          return '<tr><td>' + kit.esc(one.subject) + '</td><td><code>' +
            kit.esc(one.fingerprint256) + '</code></td></tr>';
        }).join('') + '</table>';
      const judged = verdict.ok
        ? kit.note(t.html('consolePolicies.transfer.verdictOk'))
        : kit.warn(t.html('consolePolicies.transfer.verdictRefused') +
                   (verdict.why ? ' ' + kit.esc(verdict.why) : ''));
      // THE QUESTION (rcbj: "present a user with a question of whether to
      // trust dsig certs from other realms"). The yes names the Issuing CA
      // it was shown, so it cannot be replayed onto another chain.
      // WHICH PROFILES TO WRITE: every one the document carries, ticked,
      // with "replaces" beside a name this realm already stores. Unticking
      // one leaves it out; with none ticked the whole document is written.
      const carried = Array.isArray(seen.profiles) ? seen.profiles : [];
      const checklist = carried.length
        ? kit.frame('<h4 id="transfer-profiles">' +
          t.html('consolePolicies.transfer.profilesHeading') + '</h4>' +
          '<p>' + t.html('consolePolicies.transfer.importSelectNote') +
          '</p>' + PoliciesPage.policyChecklist(carried, true, t))
        : '';
      const answer = !verdict.ok ? ''
        : origin === 'foreign'
          ? '<form method="post" action="/admin/policies">' +
            hidden('action', 'import') + hidden('document', pasted) +
            hidden('trustSigner', 'true') +
            hidden('issuerFingerprint', String(seen.issuerFingerprint)) +
            checklist +
            kit.warn(t.html('consolePolicies.transfer.question',
                            { fingerprint: String(seen.issuerFingerprint) })) +
            '<p><button>' + t.html('consolePolicies.transfer.trustAndImport') +
            '</button></p></form>'
          : '<form method="post" action="/admin/policies">' +
            hidden('action', 'import') + hidden('document', pasted) +
            checklist +
            '<p><button>' + t.html('consolePolicies.transfer.importTrusted') +
            '</button></p></form>';
      result = kit.frame('<h3 id="transfer-signer">' +
        t.html('consolePolicies.transfer.resultHeading') + '</h3>' +
        '<p>' + lead + '</p>' + facts +
        kit.frame('<h4>' + t.html('consolePolicies.transfer.chain') +
                  '</h4>' + chain + judged) + answer);
    }
    return '<h2 id="transfer">' + t.html('consolePolicies.transfer.heading') +
      '</h2>' + kit.note(t.html('consolePolicies.transfer.lead')) +
      PoliciesPage.transferSigner(view.transfer, t) +
      exportForm + importForm + result;
  }

  /**
   * One policy's Export button (rcbj 2026-11-14): a form posting `export`
   * with that one policy as the selection, whose answer is the signed
   * document as a download.
   *
   * @param kind - the policy's kind
   * @param name - its name within the kind
   * @param t - the page's translator (#539)
   * @returns the form as HTML
   */
  static exportOneForm(kind, name, t) {
    return '<form method="post" action="/admin/policies#transfer" ' +
      'class="inline"><input type="hidden" name="action" value="export">' +
      '<input type="hidden" name="policies" value="' +
      kit.esc(JSON.stringify({ kind: String(kind), name: String(name) })) +
      '"><button class="secondary"' +
      kit.tip(t.text('consolePolicies.transfer.exportOneTip',
                     { kind: String(kind), name: String(name) })) + '>' +
      t.html('consolePolicies.transfer.exportOne') + '</button></form>';
  }

  /**
   * A checklist of policies, a box per policy named `policies` whose value is
   * its `{ kind, name }` as JSON (the selection an operation takes as
   * `policies`), and a Select all switch the runtime wires
   * (`data-check-all`).
   *
   * @param rows - `{ kind, name, named?, replaces? }` per policy
   * @param ticked - whether every box starts ticked
   * @param t - the page's translator (#539)
   * @returns the checklist as HTML
   */
  static policyChecklist(rows, ticked, t) {
    const marks = rows.some(function (one) {
      return one.replaces !== undefined;
    });
    return '<p><label><input type="checkbox" data-check-all="policies"' +
      (ticked ? ' checked' : '') + '> ' +
      t.html('consolePolicies.transfer.selectAll') + '</label></p>' +
      '<table class="transfer-checklist"><tr><th></th><th>' +
      t.html('consolePolicies.profiles.kind') + '</th><th>' +
      t.html('consolePolicies.profiles.profile') + '</th>' +
      (marks ? '<th>' + t.html('consolePolicies.transfer.inThisRealm') +
               '</th>' : '') + '</tr>' +
      rows.map(function (one) {
        const value = JSON.stringify({ kind: String(one.kind),
                                       name: String(one.name) });
        return '<tr><td><input type="checkbox" name="policies" value="' +
          kit.esc(value) + '"' + (ticked ? ' checked' : '') +
          ' aria-label="' + kit.esc(t.text(
            'consolePolicies.transfer.pick',
            { kind: String(one.kind), name: String(one.name) })) +
          '"></td><td><code>' + kit.esc(one.kind) + '</code></td><td>' +
          kit.esc(one.name) + (one.named ? ' <span class="sub">' +
            t.html('consolePolicies.transfer.namedPolicy') + '</span>' : '') +
          '</td>' + (marks ? '<td>' + (one.replaces
            ? '<strong>' + t.html('consolePolicies.transfer.replaces') +
              '</strong>'
            : '<span class="sub">' + t.html('consolePolicies.transfer.isNew') +
              '</span>') + '</td>' : '') + '</tr>';
      }).join('') + '</table>';
  }

  /**
   * Draws the tab's account of this realm's own export signer and the
   * signers it trusts, from `GET /admin-api/policies/transfer` (composed into
   * the view as `transfer`): the algorithm, the paranoid row, the Policy
   * Export Signing CA with the fingerprint another realm names to trust it,
   * and the other realms' chains this realm holds for policy-signer. Nothing
   * when the view carries no `transfer`.
   *
   * @param transfer - the transfer view, or undefined
   * @param t - the page's translator (#539)
   * @returns the section as HTML
   */
  static transferSigner(transfer, t) {
    if (!transfer || typeof transfer !== 'object') {
      return '';
    }
    const yesNo = function (on) {
      return on ? t.html('consolePolicies.yes') : t.html('consolePolicies.no');
    };
    const ca = transfer.issuingCa;
    const caTable = ca
      ? '<table>' +
        '<tr><th>' + t.html('consolePolicies.transfer.subject') +
        '</th><td>' + kit.esc(ca.subject) + '</td></tr>' +
        '<tr><th>' + t.html('consolePolicies.transfer.view.validity') +
        '</th><td>' + kit.esc(ca.notBefore) + ' – ' + kit.esc(ca.notAfter) +
        '</td></tr>' +
        '<tr><th>' + t.html('consolePolicies.transfer.fingerprint') +
        '</th><td><code>' + kit.esc(ca.fingerprint256) + '</code></td></tr>' +
        '<tr><th>x5t#S256</th><td><code>' + kit.esc(ca['x5t#S256']) +
        '</code></td></tr></table>' +
        kit.note(t.html('consolePolicies.transfer.view.fingerprintNote'))
      : kit.note(t.html('consolePolicies.transfer.view.noIssuingCa'));
    const trusted = transfer.trustedSigners || [];
    const trustedTable = trusted.length
      ? '<table><tr><th>' + t.html('consolePolicies.transfer.subject') +
        '</th><th>' + t.html('consolePolicies.transfer.view.kind') +
        '</th><th>' + t.html('consolePolicies.transfer.fingerprint') +
        '</th><th>' + t.html('consolePolicies.transfer.view.addedBy') +
        '</th></tr>' +
        trusted.map(function (one) {
          return '<tr><td>' + kit.esc(one.subject) + '</td><td>' +
            kit.esc(one.kind) + '</td><td><code>' +
            kit.esc(one.fingerprint256) + '</code></td><td>' +
            kit.esc(one.addedBy || '') + '</td></tr>';
        }).join('') + '</table>'
      : kit.note(t.html('consolePolicies.transfer.view.noneTrusted'));
    return kit.frame('<h3 id="transfer-signer-own">' +
      t.html('consolePolicies.transfer.view.signerHeading') + '</h3>' +
      '<table>' +
      '<tr><th>' + t.html('consolePolicies.transfer.view.algorithm') +
      '</th><td><code>' + kit.esc(transfer.algorithm) + '</code></td></tr>' +
      '<tr><th>' + t.html('consolePolicies.transfer.view.paranoid') +
      '</th><td>' + yesNo(transfer.paranoidPolicySigner) + '</td></tr>' +
      '</table>' +
      kit.frame('<h4>' + t.html('consolePolicies.transfer.view.issuingCa') +
      '</h4>' + caTable)) +
      kit.frame('<h3 id="transfer-trusted">' +
      t.html('consolePolicies.transfer.view.trustedHeading') + '</h3>' +
      trustedTable);
  }

  /**
   * Draws the authentication policy section of /admin/policies: the mail and
   * NIST warnings, where the profile comes from, the forms, and which
   * mechanisms are accepted as a first and a second factor.
   *
   * @param view - the policies view from adminViews.policiesView()
   * @param t - the page's translator (#539)
   * @returns the section as HTML
   */
  static authnPolicySection(view, t, state?) {
    const kind = view.kinds.filter(function (k) {
      return k.id === 'authn';
    })[0];
    const ap = view.authn;
    const profile = ap.profile;
    const yesNo = function (value, active) {
      return value === null ? '<span class="off">—</span>'
        : value ? (active ? t.html('consolePolicies.yes')
          : t.html('consolePolicies.authn.yesInactive'))
          : t.html('consolePolicies.no');
    };
    const out =
      '<h2 id="authn">' + t.html('consolePolicies.authn.heading') + '</h2>' +
      kit.note(t.html('consolePolicies.authn.lead')) +

      (ap.mail.usable ? ''
        : kit.warn(t.html('consolePolicies.authn.noMail') +
          '<a href="/admin/mail">' +
          t.html('consolePolicies.authn.noMailLink') + '</a>.')) +

      kit.warn('<strong>' + t.html('consolePolicies.authn.emailWarning') +
        '</strong> ' + kit.esc(ap.nistWarning));
    // THREE SUB-TABS, AS THE PASSKEY POLICY HAS (rcbj, 2026-10-29): Default
    // (the realm's own policy, its forms and what it accepts now), Named
    // policies (each one an application may name, #1148) and New policy.
    // The schema is reference for all three, so it stays under them.
    const named = PoliciesPage.namedAuthnPoliciesSection(ap, t, state);
    const byDefault =
      PoliciesPage.policyProblems(profile, t) +

      kit.note(profile.from === 'realm'
        ? t.html('consolePolicies.authn.fromRealm', { dn: profile.dn })
        : profile.from === 'default-realm'
          ? t.html('consolePolicies.authn.fromDefaultRealm',
            { dn: profile.dn })
          : t.html('consolePolicies.authn.builtIn')) +

      PoliciesPage.policyForms(kind, ap, 'ap-',
        kit.note(t.html('consolePolicies.authn.checked')), t) +

      // A FRAME EACH (`secframe`, rcbj 2026-11-16): a sub-tab's content,
      // and each `<h3>` block; `body()` frames the kind's section.
      kit.frame('<h3 id="authn-now">' + t.html('consolePolicies.authn.now') +
      '</h3>' +
      '<ul>' + ap.rules.map(function (rule) {
        return '<li>' + kit.esc(rule) + '</li>';
      }).join('') + '</ul>' +
      '<table><tr><th>' + t.html('consolePolicies.authn.mechanism') +
      '</th><th>' + t.html('consolePolicies.authn.first') + '</th>' +
      '<th>' + t.html('consolePolicies.authn.second') + '</th></tr>' +
      ap.mechanisms.map(function (m) {
        return '<tr><td>' + kit.esc(m.label) + '</td><td>' +
          yesNo(m.primary, m.active) + '</td><td>' +
          yesNo(m.secondFactor, m.active) + '</td></tr>';
      }).join('') + '</table>' +
      kit.note(t.html('consolePolicies.authn.dash')));
    return out + kit.subTabbedPanels(kind.label, [
      { id: 'authn-sub-default',
        label: t.text('consolePolicies.sub.default'),
        html: kit.frame(byDefault) },
      { id: 'authn-sub-named',
        label: t.text('consolePolicies.sub.named'),
        html: kit.frame(named.list) },
      { id: 'authn-sub-new',
        label: t.text('consolePolicies.sub.new'),
        html: kit.frame('<h3 id="authn-new">' +
          t.html('consolePolicies.authnNamed.newHeading') + '</h3>' +
          PoliciesPage.newPolicyLink('authn', t)) }
    ]) +
      kit.frame('<h3 id="authn-schema">' + t.html('consolePolicies.schema') +
      '</h3>' +
      PoliciesPage.policySchemaTables(ap.schema, t));
  }

  // ---------------------------------------------------------------------------
  // NAMED AUTHENTICATION POLICIES (#1148, rcbj 2026-10-29): the policies an
  // application names in `appAuthnPolicy` — and, since #1237, a group in
  // `stsAuthnPolicy` — each holding the first-factor mechanisms and the
  // second factors it allows, and a precedence. A row each — its lists, what
  // names it, a Change form under a disclosure and a Delete — and a form for
  // a new one. Each checkbox group posts an EMPTY value first, so a policy
  // saved with nothing ticked is an empty list ("every one"), and the save
  // replaces a policy of the same name.
  //
  // THE GENERIC NAMED-POLICY SECTION WHERE IT FITS (#1237, rule 3cx): the
  // precedence row, the "named by" line and their sentences are
  // `namedProfileParts()`'s, read from the member's `references`; the two
  // checkbox lists stay this kind's own, because a named authentication
  // policy holds them and none of the realm policy's rows.
  // ---------------------------------------------------------------------------
  /**
   * Draws the named authentication policies of the authentication tab: the
   * list for its Named policies sub-tab and the form for its New policy one.
   *
   * @param ap - the authentication policy's member of the policies view
   * @param t - the page's translator (#539)
   * @returns `{ list, add }`, each as HTML
   */
  static namedAuthnPoliciesSection(ap, t, state?) {
    const vocabulary = ap.vocabulary || { mechanisms: [], secondFactors: [] };
    const named = ap.named || [];
    const references = ap.references || {};
    const draft = (((state && state.policyDrafts) || {})['authn-new']) || null;
    const refused = (((state && state.policySaveErrors) || {})['authn-new']) ||
      [];
    const draftValue = function (key, fallback) {
      if (!draft || draft[key] === undefined) {
        return fallback;
      }
      const value = draft[key];
      return Array.isArray(value) ? String(value[0] || '') : String(value);
    };
    const draftValues = function (key) {
      if (!draft || draft[key] === undefined) {
        return [];
      }
      const value = draft[key];
      return (Array.isArray(value) ? value : [value]).map(String);
    };
    // What names a policy (#1237): `{ applications, groups, people }`, or
    // a list of applications from a view before groups could name one.
    const holdersOf = function (policy) {
      const by = policy.namedBy || {};
      return Array.isArray(by) ? { applications: by, groups: [], people: [] }
        : { applications: by.applications || [], groups: by.groups || [],
            people: by.people || [] };
    };
    const heldBy = function (policy) {
      const by = holdersOf(policy);
      return by.applications.length + by.groups.length + by.people.length;
    };
    const namedByCell = function (policy) {
      const by = holdersOf(policy);
      const listed = function (values) {
        return values.length ? kit.codeList(values)
          : '<span class="state-none">—</span>';
      };
      if (!heldBy(policy)) {
        return '<span class="state-none">' +
          t.html('consolePolicies.authnNamed.nobody') + '</span>';
      }
      return t.html('consolePolicies.named.namedByApplications',
                    { attribute: references.application ||
                                 'appAuthnPolicy' }) + ': ' +
        listed(by.applications) + '<br>' +
        t.html('consolePolicies.named.namedByGroups',
               { attribute: references.group || 'stsAuthnPolicy' }) + ': ' +
        listed(by.groups);
    };
    const boxes = function (member, ids, held, prefix) {
      return '<input type="hidden" name="' + member + '" value="">' +
        ids.map(function (id) {
          return '<label class="fg-radio"><input type="checkbox" name="' +
            member + '" value="' + kit.esc(id) + '" id="' +
            kit.esc(prefix + member + '-' + id) + '"' +
            (held.indexOf(id) >= 0 ? ' checked' : '') + '> ' +
            kit.esc(id) + '</label>';
        }).join(' ');
    };
    const form = function (policy) {
      const prefix = 'nap-' + (policy ? policy.name : 'new') + '-';
      return '<form method="post" action="/admin/policies#authn-named">' +
        '<input type="hidden" name="action" ' +
        'value="save-named-authn-policy">' +
        (policy
          ? '<input type="hidden" name="name" value="' +
            kit.esc(policy.name) + '">'
          : '<input type="hidden" name="newProfile" value="1">' +
            PoliciesPage.nameCell(prefix + 'name', 'name',
              t.html('consolePolicies.authnNamed.name'),
              draftValue('name', ''), 'passkeys-only', 62, t)) +
        '<div class="formrow"><label for="' + prefix + 'description">' +
        t.html('consolePolicies.form.description') + '</label> ' +
        '<input type="text" id="' + prefix + 'description" ' +
        'name="description" size="60" maxlength="1024" value="' +
        kit.esc(policy ? policy.description
                       : draftValue('description', '')) + '"></div>' +
        '<div class="formrow"><label for="' + prefix + 'precedence">' +
        t.html('consolePolicies.named.precedence') + '</label> ' +
        '<input type="number" id="' + prefix + 'precedence" ' +
        'name="precedence" min="1" max="1000" value="' +
        kit.esc(policy ? String(policy.precedence || 100)
                       : draftValue('precedence', '100')) + '"> ' +
        '<span class="sub">' + t.html('consolePolicies.named.lowestApplies') +
        '</span></div>' +
        '<div class="formrow"><span>' +
        t.html('consolePolicies.authnNamed.first') + '</span> ' +
        boxes('mechanisms', vocabulary.mechanisms,
              policy ? policy.mechanisms : draftValues('mechanisms'),
              prefix) + '</div>' +
        '<div class="formrow"><span>' +
        t.html('consolePolicies.authnNamed.second') + '</span> ' +
        boxes('secondFactors', vocabulary.secondFactors,
              policy ? policy.secondFactors : draftValues('secondFactors'),
              prefix) + '</div>' +
        '<div class="formrow"><button>' +
        t.html('consolePolicies.authnNamed.save') + '</button></div></form>';
    };
    const none = '<span class="state-none">' +
      t.html('consolePolicies.authnNamed.every') + '</span>';
    const listCell = function (list) {
      return list.length ? kit.codeList(list) : none;
    };
    const rows = named.map(function (policy) {
      return '<tr><td><code>' + kit.esc(policy.name) + '</code>' +
        t.html('consolePolicies.named.precedenceOf',
               { n: String(policy.precedence || 100) }) +
        (policy.description ? '<br><span class="sub">' +
          kit.esc(policy.description) + '</span>' : '') + '</td><td>' +
        listCell(policy.mechanisms) + '</td><td>' +
        listCell(policy.secondFactors) + '</td><td>' +
        namedByCell(policy) +
        '</td><td><details><summary>' +
        t.html('consolePolicies.authnNamed.change') + '</summary>' +
        form(policy) + '</details>' +
        PoliciesPage.exportOneForm('authn', policy.name, t) +
        '<form method="post" action="/admin/policies#authn-named" ' +
        'class="inline"><input type="hidden" name="action" ' +
        'value="delete-named-authn-policy"><input type="hidden" ' +
        'name="name" value="' + kit.esc(policy.name) + '"><button ' +
        'class="secondary"' + (heldBy(policy)
          ? ' disabled' + kit.tip(t.text('consolePolicies.authnNamed.inUse'))
          : '') + '>' + t.html('consolePolicies.authnNamed.delete') +
        '</button></form></td></tr>';
    }).join('');
    return {
      list: '<h3 id="authn-named">' +
        t.html('consolePolicies.authnNamed.heading') + '</h3>' +
        kit.note(t.html('consolePolicies.authnNamed.lead')) +
        '<table><tr><th>' + t.html('consolePolicies.authnNamed.name') +
        '</th><th>' + t.html('consolePolicies.authnNamed.first') +
        '</th><th>' + t.html('consolePolicies.authnNamed.second') +
        '</th><th>' + t.html('consolePolicies.authnNamed.namedBy') +
        '</th><th></th></tr>' +
        (rows || '<tr><td colspan="5" class="sub">' +
          t.html('consolePolicies.authnNamed.empty') + '</td></tr>') +
        '</table>',
      add: '<h3 id="authn-new">' +
        t.html('consolePolicies.authnNamed.newHeading') + '</h3>' +
        (refused.length
          ? kit.warn(refused.map(function (one) {
            return kit.esc(one);
          }).join(' '), 'That was refused')
          : '') +
        form(null)
    };
  }

  // ---------------------------------------------------------------------------
  // THE ATTRIBUTE POLICY (#396): rcbj's "a list of all attributes, custom
  // attributes, ability to add a new attribute, and require each individual
  // attribute as needed". Three parts, one tab: every attribute a person here
  // may be given, each with a Required box (the save form); the realm's
  // custom attributes, each with Remove; and a form that defines one.
  //
  // #700: each custom attribute says whether the user portal shows it to
  // the person and lets them edit it, and folds a form (`<details>`, no
  // script) that changes its label, description and those two flags
  // through `update-person-attribute`. Its two boxes are sent as `false`
  // when unticked (`ConsoleRuntime.uncheckedBoxes()`), so the form states
  // the whole of both flags.
  //
  // **THE SAVE FORM CARRIES A HIDDEN, EMPTY `requiredAttributes` FIRST**, so
  // a form with every box unticked still sends the member — an empty list,
  // which is a choice — where a form that sent nothing would be refused as a
  // save that forgot the field. A ticked box's value follows it.
  // `uid`, `cn` and `sn` are drawn ticked and disabled: always required.
  // ---------------------------------------------------------------------------
  /**
   * Draws the attribute policy section of /admin/policies: enforcement,
   * where the profile comes from, every attribute with its Required box, the
   * people who lack one, the realm's custom attributes and the form that
   * defines one, and the schema.
   *
   * @param view - the policies view from adminViews.policiesView()
   * @param t - the page's translator (#539)
   * @returns the section as HTML
   */
  static attributePolicySection(view, t, state?, onlyAdd?) {
    const kind = view.kinds.filter(function (k) {
      return k.id === 'attributes';
    })[0];
    const ap = view.attributes;
    const profile = ap.profile;
    const saveAction = kind.actions[0];
    const resetAction = kind.actions[1];
    const listOf = function (value) {
      return (Array.isArray(value) ? value : String(value || '').split(','))
        .map(function (one) {
          return String(one).trim().toLowerCase();
        }).filter(Boolean);
    };
    // THE CHECKBOX TABLE, one per profile (#1241): every attribute a person
    // here may be given, ticked where `listed` names it. `inForce` is drawn
    // for the default profile only, which is what `catalogue` reports.
    const requiredTable = function (listed, prefix, inForce) {
      const rows = ap.catalogue.map(function (row) {
        const id = prefix + 'req-' + row.name;
        const ticked = row.locked ||
          listed.indexOf(row.name.toLowerCase()) >= 0;
        return '<tr><td><input type="checkbox" id="' + kit.esc(id) + '" ' +
          'name="requiredAttributes" value="' + kit.esc(row.name) + '"' +
          (ticked ? ' checked' : '') + (row.locked ? ' disabled' : '') +
          '></td><td><label for="' + kit.esc(id) + '"><code>' +
          kit.esc(row.name) + '</code></label></td><td>' +
          kit.esc(row.label) + '</td><td>' + (row.custom
            ? t.html('consolePolicies.attributes.custom')
            : kit.esc(row.schema)) + '</td>' + (inForce
            ? '<td>' + (row.locked
              ? t.html('consolePolicies.attributes.always')
              : row.required ? t.html('consolePolicies.yes')
                : '<span class="state-none">' + t.html('consolePolicies.no') +
                  '</span>') + '</td>'
            : '') + '</tr>';
      }).join('');
      return '<input type="hidden" name="requiredAttributes" value="">' +
        kit.wideTable(t.text('consolePolicies.attributes.tableLabel'),
          '<table><tr><th>' + t.html('consolePolicies.attributes.required') +
          '</th><th>' + t.html('consolePolicies.field.attribute') +
          '</th><th>' + t.html('consolePolicies.attributes.label') +
          '</th><th>' + t.html('consolePolicies.attributes.definedBy') +
          '</th>' + (inForce ? '<th>' +
            t.html('consolePolicies.attributes.inForce') + '</th>' : '') +
          '</tr>' + rows + '</table>');
    };
    const descriptionRow = function (id, value) {
      return '<div class="formrow"><label for="' + kit.esc(id) + '">' +
        t.html('consolePolicies.form.description') + '</label> ' +
        '<input type="text" id="' + kit.esc(id) + '" name="description" ' +
        'size="60" maxlength="1024" value="' + kit.esc(value || '') +
        '" placeholder="' +
        kit.esc(t.text('consolePolicies.form.descriptionPlaceholder')) +
        '"></div>';
    };
    const precedenceRow = function (id, value) {
      return '<div class="formrow"><label for="' + kit.esc(id) + '">' +
        t.html('consolePolicies.named.precedence') + '</label> ' +
        '<input type="number" id="' + kit.esc(id) + '" name="precedence" ' +
        'min="1" max="1000" value="' + kit.esc(value || 100) + '"> ' +
        '<span class="sub">' + t.html('consolePolicies.named.lowestApplies') +
        '</span></div>';
    };
    const saveForm = '<form method="post" action="/admin/policies">' +
      '<input type="hidden" name="action" value="' + kit.esc(saveAction) +
      '">' +
      '<input type="hidden" name="profile" value="' + kit.esc(profile.name) +
      '">' +
      requiredTable(listOf(profile.requiredAttributes), 'ap-', true) +
      descriptionRow('ap-description', profile.description) +
      '<p><button>' + t.html('consolePolicies.saveProfile') +
      '</button></p></form>' +
      (profile.stored
        ? '<form method="post" action="/admin/policies" class="inline">' +
          '<input type="hidden" name="action" value="' +
          kit.esc(resetAction) + '"><input type="hidden" ' +
          'name="profile" value="' + kit.esc(profile.name) + '"><button ' +
          'class="secondary">' + t.html('consolePolicies.form.remove') +
          '</button></form>'
        : '');
    // THE PEOPLE WHO LACK ONE: counted only when asked (a walk of the
    // realm's people), and the filter that finds them always.
    const missing = (ap.missingAsked
      ? (ap.missing === null || ap.missing === undefined
        ? t.html('consolePolicies.attributes.missingNotCounted')
        : t.html('consolePolicies.attributes.missingCount',
                 { n: String(ap.missing) }))
      : '<a href="/admin/policies?missing=count#attributes">' +
        t.html('consolePolicies.attributes.missingAsk') + '</a>') +
      t.html('consolePolicies.attributes.missingFilter') +
      '<code>' + kit.esc(ap.missingFilter) + '</code>.';
    const syntaxOptions = ap.syntaxes.map(function (one) {
      return '<option value="' + kit.esc(one.id) + '" title="' +
        kit.esc(one.what) + '">' + kit.esc(one.id) + '</option>';
    }).join('');
    // THE TWO PORTAL BOXES (#700), for the define form and each row's
    // change form: ticked where the definition says so.
    const portalBoxes = function (prefix, visible, editable) {
      return '<tr><td>' + t.html('consolePolicies.attributes.portal') +
        '</td><td><input type="checkbox" id="' + kit.esc(prefix) +
        'visible" name="portalVisible" value="true"' +
        (visible ? ' checked' : '') + '> <label for="' + kit.esc(prefix) +
        'visible">' + t.html('consolePolicies.attributes.portalVisible') +
        '</label><br><input type="checkbox" id="' + kit.esc(prefix) +
        'editable" name="portalEditable" value="true"' +
        (editable ? ' checked' : '') + '> <label for="' + kit.esc(prefix) +
        'editable">' + t.html('consolePolicies.attributes.portalEditable') +
        '</label><div class="sub">' +
        t.html('consolePolicies.attributes.portalNote') + '</div></td></tr>';
    };
    // THE MASKED BOX (ASVS 5.0.0 14.2.6): whether the console and the
    // portal draw this attribute's values masked, with a Show control.
    const maskedBox = function (prefix, masked) {
      return '<tr><td>' + t.html('consolePolicies.attributes.masked') +
        '</td><td><input type="checkbox" id="' + kit.esc(prefix) +
        'masked" name="masked" value="true"' +
        (masked ? ' checked' : '') + '> <label for="' + kit.esc(prefix) +
        'masked">' + t.html('consolePolicies.attributes.maskedBox') +
        '</label><div class="sub">' +
        t.html('consolePolicies.attributes.maskedNote') + '</div></td></tr>';
    };
    const portalState = function (one) {
      return one.portalEditable
        ? t.html('consolePolicies.attributes.portalStateEditable')
        : one.portalVisible
          ? t.html('consolePolicies.attributes.portalStateVisible')
          : '<span class="state-none">' +
            t.html('consolePolicies.attributes.portalStateHidden') + '</span>';
    };
    const changeForm = function (one) {
      const prefix = 'ap-edit-' + one.name + '-';
      return '<details><summary>' +
        t.html('consolePolicies.attributes.change') + '</summary>' +
        '<form method="post" action="/admin/policies">' +
        '<input type="hidden" name="action" value="' +
        kit.esc(ap.actions.update) + '"><input type="hidden" name="name" ' +
        'value="' + kit.esc(one.name) + '"><table>' +
        '<tr><td><label for="' + kit.esc(prefix) + 'label">' +
        t.html('consolePolicies.attributes.label') + '</label></td><td>' +
        '<input type="text" id="' + kit.esc(prefix) + 'label" name="label" ' +
        'required maxlength="128" size="40" value="' + kit.esc(one.label) +
        '"></td></tr><tr><td><label for="' + kit.esc(prefix) +
        'description">' + t.html('consolePolicies.attributes.description') +
        '</label></td><td><input type="text" id="' + kit.esc(prefix) +
        'description" name="description" maxlength="1024" size="60" ' +
        'value="' + kit.esc(one.description) + '"></td></tr>' +
        portalBoxes(prefix, one.portalVisible, one.portalEditable) +
        maskedBox(prefix, one.masked) +
        '</table><p class="sub">' +
        t.html('consolePolicies.attributes.changeFixed') + '</p><p><button>' +
        t.html('consolePolicies.attributes.saveChange') +
        '</button></p></form></details>';
    };
    const custom = ap.custom.length
      ? '<table><tr><th>' + t.html('consolePolicies.field.attribute') +
        '</th><th>' + t.html('consolePolicies.attributes.label') + '</th><th>' +
        t.html('consolePolicies.attributes.syntax') + '</th><th>' +
        t.html('consolePolicies.attributes.values') + '</th><th>' +
        t.html('consolePolicies.attributes.description') + '</th><th>' +
        t.html('consolePolicies.attributes.portal') + '</th><th>' +
        '</th></tr>' +
        ap.custom.map(function (one) {
          return '<tr><td><code>' + kit.esc(one.name) + '</code></td><td>' +
            kit.esc(one.label) + '</td><td><code>' + kit.esc(one.syntax) +
            '</code></td><td>' + (one.multi
              ? t.html('consolePolicies.attributes.several')
              : t.html('consolePolicies.attributes.one')) + '</td><td>' +
            kit.esc(one.description) + '</td><td>' + portalState(one) +
            (one.masked
              ? '<div class="sub">' +
                t.html('consolePolicies.attributes.maskedState') + '</div>'
              : '') +
            '</td><td>' + changeForm(one) +
            '<form method="post" action="/admin/policies" class="inline">' +
            '<input type="hidden" name="action" value="' +
            kit.esc(ap.actions.remove) + '"><input type="hidden" ' +
            'name="name" value="' + kit.esc(one.name) + '"><button ' +
            'class="secondary">' +
            t.html('consolePolicies.attributes.removeCustom') +
            '</button></form></td></tr>';
        }).join('') + '</table>'
      : '<p>' + t.html('consolePolicies.attributes.noCustom') + '</p>';
    const defineForm = '<form method="post" action="/admin/policies">' +
      '<input type="hidden" name="action" value="' +
      kit.esc(ap.actions.define) + '">' +
      '<table><tr><td><label for="ap-new-name">' +
      t.html('consolePolicies.field.attribute') + '</label></td><td>' +
      '<input type="text" id="ap-new-name" name="name" required ' +
      'maxlength="64" size="32" ' +
      'placeholder="employeeBadge"></td></tr>' +
      '<tr><td><label for="ap-new-label">' +
      t.html('consolePolicies.attributes.label') + '</label></td><td>' +
      '<input type="text" id="ap-new-label" name="label" required ' +
      'maxlength="128" size="40" placeholder="' +
      kit.esc(t.text('consolePolicies.attributes.labelPlaceholder')) +
      '"></td></tr>' +
      '<tr><td><label for="ap-new-syntax">' +
      t.html('consolePolicies.attributes.syntax') + '</label></td><td>' +
      '<select id="ap-new-syntax" name="syntax">' + syntaxOptions +
      '</select></td></tr>' +
      '<tr><td><label for="ap-new-multi">' +
      t.html('consolePolicies.attributes.values') + '</label></td><td>' +
      '<select id="ap-new-multi" name="multiValued">' +
      '<option value="single">' + t.html('consolePolicies.attributes.one') +
      '</option><option value="multiple">' +
      t.html('consolePolicies.attributes.several') + '</option></select>' +
      '</td></tr>' +
      '<tr><td><label for="ap-new-description">' +
      t.html('consolePolicies.attributes.description') + '</label></td><td>' +
      '<input type="text" id="ap-new-description" name="description" ' +
      'maxlength="1024" size="60"></td></tr>' +
      portalBoxes('ap-new-', false, false) + maskedBox('ap-new-', false) +
      '</table>' +
      '<p><button>' + t.html('consolePolicies.attributes.define') +
      '</button></p></form>';
    // THE NAMED PROFILES (#1241): each with its precedence, what names it
    // (read-only; a person and a group each name theirs on their own page),
    // its form, its Remove and its sentences. The people come from the
    // API's asynchronous view; the synchronous one names none.
    const listed = function (values) {
      return values && values.length ? kit.codeList(values)
        : '<span class="state-none">—</span>';
    };
    const named = (ap.named || []).map(function (one) {
      const prefix = 'ap-' + one.name + '-';
      const by = one.namedBy || {};
      const value = (one.fields || []).filter(function (field) {
        return field.key === 'requiredAttributes';
      })[0];
      // A FRAME EACH (`secframe`, rcbj 2026-11-16): a named profile here,
      // a sub-tab's content and each `<h3>` below; `body()` frames the
      // kind's section.
      return kit.frame('<h4 id="attributes-profile-' + kit.esc(one.name) +
        '">' +
        kit.esc(one.name) + t.html('consolePolicies.named.precedenceOf',
                                   { n: String(one.precedence) }) +
        '</h4><p class="sub">' +
        t.html('consolePolicies.named.namedByPeople',
               { attribute: 'stsAttributePolicy' }) + ': ' +
        listed(by.people) + ' · ' +
        t.html('consolePolicies.named.namedByGroups',
               { attribute: 'stsAttributePolicy' }) + ': ' +
        listed(by.groups) + '</p>' +
        '<form method="post" action="/admin/policies">' +
        '<input type="hidden" name="action" value="' + kit.esc(saveAction) +
        '"><input type="hidden" name="profile" value="' +
        kit.esc(one.name) + '">' +
        precedenceRow(prefix + 'precedence', one.precedence) +
        requiredTable(listOf(value ? value.value : ''), prefix, false) +
        descriptionRow(prefix + 'description', one.description) +
        '<p><button>' + t.html('consolePolicies.saveProfile') +
        '</button></p></form>' +
        '<form method="post" action="/admin/policies" class="inline">' +
        '<input type="hidden" name="action" value="' +
        kit.esc(resetAction) + '"><input type="hidden" name="profile" ' +
        'value="' + kit.esc(one.name) + '"><button class="secondary">' +
        t.html('consolePolicies.named.remove') + '</button></form>' +
        '<ul>' + (one.rules || []).map(function (rule) {
          return '<li>' + kit.esc(rule) + '</li>';
        }).join('') + '</ul>');
    }).join('');
    // THE NEW POLICY FORM, with a refused create's own fields kept (#841).
    const draftKey = PoliciesPage.draftKeyOf(kind.id);
    const draft = ((state && state.policyDrafts) || {})[draftKey] || null;
    const refused = ((state && state.policySaveErrors) || {})[draftKey];
    const posted = function (key) {
      const held = draft ? draft[key] : undefined;
      return Array.isArray(held) ? held : held === undefined ? undefined
        : String(held);
    };
    const firstOf = function (key) {
      const held = posted(key);
      return Array.isArray(held) ? String(held[0] || '') : (held || '');
    };
    const addForm = (refused && refused.length
        ? kit.warn(refused.map(function (one) {
          return kit.esc(one);
        }).join(' '), 'That was refused')
        : '') +
      '<form method="post" action="/admin/policies">' +
      '<input type="hidden" name="action" value="' + kit.esc(saveAction) +
      '"><input type="hidden" name="newProfile" value="1">' +
      PoliciesPage.nameCell('ap-new-profile', 'profile',
        t.html('consolePolicies.named.name'), firstOf('profile'),
        'contractors', 63, t) +
      precedenceRow('ap-new-precedence', firstOf('precedence') || 100) +
      requiredTable(draft ? listOf(posted('requiredAttributes'))
                          : listOf(profile.requiredAttributes),
                    'ap-new-', false) +
      descriptionRow('ap-new-description', firstOf('description')) +
      '<p><button>' + t.html('consolePolicies.named.add') +
      '</button></p></form>';
    // NEW POLICY'S OWN PAGE (#1132) draws this form and nothing else.
    if (onlyAdd) {
      return addForm;
    }
    // FOUR SUB-TABS (#1241), the passkey policy's three and the realm's
    // custom attributes, which every profile may require and none owns.
    return '<h2 id="attributes">' + kit.esc(kind.label) + '</h2>' +
      kit.note(t.html('consolePolicies.attributes.lead')) +
      (ap.enforced
        ? '<div class="ok">' +
          t.html('consolePolicies.attributes.enforced') + '</div>'
        : kit.warn(t.html('consolePolicies.attributes.notEnforced') +
          '<a href="/admin/config">' +
          t.html('consolePolicies.configuration') + '</a>.')) +
      kit.subTabbedPanels(kind.label, [
        { id: 'attributes-sub-default',
          label: t.text('consolePolicies.sub.default'),
          html: kit.frame('<h3>' +
            t.html('consolePolicies.attributes.heading') + '</h3>' +
            PoliciesPage.policyProblems(profile, t) +
            kit.note(profile.from === 'realm'
              ? t.html('consolePolicies.attributes.fromRealm',
                       { dn: profile.dn })
              : profile.from === 'default-realm'
                ? t.html('consolePolicies.attributes.fromDefaultRealm',
                         { dn: profile.dn })
                : t.html('consolePolicies.attributes.builtIn')) +
            saveForm +
            '<ul>' + ap.rules.map(function (rule) {
              return '<li>' + kit.esc(rule) + '</li>';
            }).join('') + '</ul>' +
            kit.note(missing)) },
        { id: 'attributes-sub-named',
          label: t.text('consolePolicies.sub.named'),
          html: kit.frame('<h3 id="attributes-named">' +
            t.html('consolePolicies.named.heading') + '</h3>' +
            kit.note(t.html('consolePolicies.attributes.namedLead')) +
            (named || '<p>' + t.html('consolePolicies.named.none') +
                      '</p>')) },
        { id: 'attributes-sub-new',
          label: t.text('consolePolicies.sub.new'),
          html: kit.frame('<h3>' +
            t.html('consolePolicies.named.addHeading') +
            '</h3>' + PoliciesPage.newPolicyLink('attributes', t)) },
        { id: 'attributes-sub-custom',
          label: t.text('consolePolicies.attributes.customHeading'),
          html: kit.frame('<h3 id="attributes-custom">' +
            t.html('consolePolicies.attributes.customHeading') + '</h3>' +
            kit.note(t.html('consolePolicies.attributes.customLead',
                            { max: String(ap.maxCustom) })) +
            custom +
            kit.frame('<h4>' +
              t.html('consolePolicies.attributes.defineHeading') +
              '</h4>' + defineForm)) }
      ]) +
      kit.frame('<h3 id="attributes-schema">' +
      t.html('consolePolicies.schema') + '</h3>' +
      PoliciesPage.policySchemaTables(ap.schema, t));
  }

  // A kind this console has nothing particular to say about: its fields,
  // its rules and its schema, from its module.
  /**
   * Draws the section of /admin/policies for a kind of policy with nothing
   * particular to say: its forms, rules and schema, from its module.
   *
   * @param view - the policies view from adminViews.policiesView()
   * @param kind - the policy kind
   * @param t - the page's translator (#539)
   * @param state - optional; the page's state: a named profile form's
   *   draft and its application search's results (#609)
   * @returns the section as HTML
   */
  static genericPolicySection(view, kind, t, state?) {
    const member = view[kind.id];
    // The kind's label and what it governs are the view's English, drawn
    // as they come; only the words around them are messages (#539).
    const head = '<h2 id="' + kit.esc(kind.id) + '">' +
      kit.esc(kind.label) + t.html('consolePolicies.defaultProfileSuffix') +
      '</h2>' +
      kit.note(t.html('consolePolicies.generic.governs') +
      kit.esc(kind.governs) +
      t.html('consolePolicies.generic.storedUnder',
        { container: kind.container }));
    // THE PASSKEY POLICY IS THREE SUB-TABS (#609, rcbj's decision 5):
    // Default (the `default` profile), Named policies (every named one,
    // each with what it selects) and New policy (the form that adds one),
    // `kit.subTabbedPanels()` as Cert issuance's SPIFFE tab has them. The
    // schema is reference for all three, so it stays under them.
    if (PoliciesPage.isTabbedKind(kind, member)) {
      const named = PoliciesPage.namedProfileParts(kind, member, t,
                                                   state || {});
      // A FRAME EACH (`secframe`, rcbj 2026-11-16): a sub-tab's content;
      // `body()` frames the kind's section.
      return head + kit.subTabbedPanels(kind.label, [
        { id: kind.id + '-sub-default',
          label: t.text('consolePolicies.sub.default'),
          html: kit.frame(PoliciesPage.policyProblems(member.profile, t) +
            PoliciesPage.policyForms(kind, member, kind.id + '-', '', t) +
            '<ul>' + member.rules.map(function (rule) {
              return '<li>' + kit.esc(rule) + '</li>';
            }).join('') + '</ul>') },
        { id: kind.id + '-sub-named',
          label: t.text('consolePolicies.sub.named'),
          html: kit.frame('<h3 id="' + kit.esc(kind.id) + '-named">' +
            t.html('consolePolicies.named.heading') + '</h3>' +
            named.list) },
        { id: kind.id + '-sub-new',
          label: t.text('consolePolicies.sub.new'),
          html: kit.frame('<h3>' + t.html('consolePolicies.named.addHeading') +
            '</h3>' + PoliciesPage.newPolicyLink(kind.id, t)) }
      ].concat(member.clients ? [
        // THE LEARNED CLIENTS (#1112), the realm's register, beside the
        // profiles whose `clientRules` row is the configured half.
        { id: kind.id + '-sub-clients',
          label: t.text('consolePolicies.sub.clients'),
          html: kit.frame(PoliciesPage.passkeyClientsSection(member.clients,
                                                             t)) }
      ] : [])) + PoliciesPage.policySchemaTables(member.schema, t);
    }
    const out = head +
      PoliciesPage.policyProblems(member.profile, t) +
      PoliciesPage.policyForms(kind, member, kind.id + '-', '', t) +
      '<ul>' + member.rules.map(function (rule) {
        return '<li>' + kit.esc(rule) + '</li>';
      }).join('') + '</ul>' +
      (Array.isArray(member.named)
        ? PoliciesPage.namedProfilesSection(kind, member, t) : '') +
      PoliciesPage.policySchemaTables(member.schema, t);
    return out;
  }

  /**
   * Draws the passkey policy's learned clients (#1112): the switch and its
   * thresholds, a page of the register — learned first — each with a Clear
   * form, and Clear all. Each form posts the kind's own act, which the
   * runtime sends to `POST /admin-api/policies/{action}`.
   *
   * @param clients - `passkey.clients` of the policies view
   * @param t - the page's translator (#539)
   * @returns the section as HTML
   */
  static passkeyClientsSection(clients, t) {
    const pg = clients.paging || { page: 1, pages: 1, per: 25, total: 0 };
    const firstRow = pg.total ? (pg.page - 1) * pg.per + 1 : 0;
    const nav = kit.pageNavPair('/admin/policies', {}, {
      page: pg.page, pages: pg.pages, param: 'clientsPage',
      noun: t.text('consolePolicies.clients.noun'), total: pg.total,
      firstRow: firstRow,
      lastRow: Math.min(pg.total, firstRow + clients.rows.length - 1) }, t);
    const clearForm = function (action, client, label) {
      return '<form method="post" action="/admin/policies" class="inline">' +
        '<input type="hidden" name="action" value="' + kit.esc(action) +
        '">' + (client === null ? ''
          : '<input type="hidden" name="client" value="' +
            kit.esc(client) + '">') +
        '<button class="secondary">' + label + '</button></form>';
    };
    const out = '<h3 id="passkey-clients">' +
      t.html('consolePolicies.clients.heading') + '</h3>' +
      kit.note(t.html('consolePolicies.clients.note', {
        threshold: String(clients.threshold),
        hours: String(clients.windowHours) })) +
      (clients.learning ? ''
        : kit.warn(t.html('consolePolicies.clients.learningOff'))) +
      (clients.rows.length
        ? nav.head + '<table><tr><th>' +
          t.html('consolePolicies.clients.client') + '</th><th>' +
          t.html('consolePolicies.clients.state') + '</th><th>' +
          t.html('consolePolicies.clients.failures') + '</th><th>' +
          t.html('consolePolicies.clients.last') + '</th><th></th></tr>' +
          clients.rows.map(function (row) {
            return '<tr><td><code>' + kit.esc(row.client) + '</code></td>' +
              '<td>' + (row.learned
                ? t.html('consolePolicies.clients.learned',
                         { at: row.learnedAt })
                : '<span class="state-none">' +
                  t.html('consolePolicies.clients.counting') + '</span>') +
              '</td><td>' + kit.esc(String(row.failures)) + '</td><td>' +
              kit.esc(row.lastAt) + '</td><td>' +
              clearForm(clients.actions.clear, row.client,
                        t.html('consolePolicies.clients.clear')) +
              '</td></tr>';
          }).join('') + '</table>' + nav.foot +
          '<p>' + clearForm(clients.actions.clearAll, null,
                            t.html('consolePolicies.clients.clearAll')) +
          '</p>'
        : '<p class="state-none">' + t.html('consolePolicies.clients.none') +
          '</p>');
    return out;
  }

  // Whether a kind is drawn as sub-tabs (#609): a kind whose registration
  // says `tabbed` (#1235: declared, so a kind adopting named policies says
  // so in its own row rather than here) and that has named profiles — the
  // passkey policy. The locale and post-login policies' named profiles are
  // drawn as they were, under the default profile.
  static isTabbedKind(kind, member) {
    return kind.tabbed === true && Array.isArray(member.named);
  }

  /**
   * Draws a kind's NAMED profiles (#535, the passkey policy): one form per
   * profile with its selectors, and a form to add one. The one that applies
   * to a sign-in is the matching profile with the lowest precedence.
   *
   * @param kind - the policy kind
   * @param member - the kind's member of the policies view
   * @param t - the page's translator (#539)
   * @returns the section as HTML
   */
  static namedProfilesSection(kind, member, t) {
    const parts = PoliciesPage.namedProfileParts(kind, member, t, {});
    // A FRAME, and the add form one inside it (`secframe`, rcbj
    // 2026-11-16).
    return kit.frame('<h3 id="' + kit.esc(kind.id) + '-named">' +
      t.html('consolePolicies.named.heading') + '</h3>' + parts.list +
      kit.frame('<h4>' + t.html('consolePolicies.named.addHeading') +
      '</h4>' + parts.add));
  }

  /**
   * The key a New policy form's draft is kept under (#841): the form's, not
   * the typed name's.
   *
   * @param kindId - the policy kind's id
   * @returns the key
   */
  static draftKeyOf(kindId) {
    return String(kindId) + '-new';
  }

  // The New policy form as a REDRAW shows it (#841): the form's own posted
  // fields laid over the blank profile, so a refused save loses nothing the
  // reader typed.
  static withDraft(named, draft) {
    if (!draft) {
      return named;
    }
    const one = function (key) {
      const value = draft[key];
      return Array.isArray(value) ? String(value[0] === undefined ? ''
                                                                  : value[0])
        : value === undefined || value === null ? undefined : String(value);
    };
    const listOf = function (key, held) {
      const text = one(key);
      return text === undefined ? held : text.split(/[,\n]/)
        .map(function (v) { return v.trim(); }).filter(Boolean);
    };
    return Object.assign({}, named, {
      name: one('profile') !== undefined ? one('profile') : named.name,
      selectApplications: listOf('selectApplications',
                                 named.selectApplications),
      selectGroups: listOf('selectGroups', named.selectGroups),
      precedence: one('precedence') !== undefined ? one('precedence')
                                                  : named.precedence,
      fields: (named.fields || []).map(function (field) {
        const posted = one(field.key);
        if (field.type === 'bool') {
          // The pair posts TRUE or FALSE. A pair that posts nothing (a
          // disabled control) is "no".
          return Object.assign({}, field, {
            value: /^(true|on|1|yes)$/i.test(String(posted || '')) });
        }
        return posted === undefined ? field
          : Object.assign({}, field, { value: posted });
      })
    });
  }

  /**
   * Draws a kind's named profiles in two parts: the list of profiles, each
   * with what it selects and its form, and the form that adds one.
   *
   * GENERIC OVER WHAT THE KIND DECLARES (#1235, rule 3cx): a box per
   * selector in `member.selectors` (`selectApplications` — the locale
   * policy's, until its applications name it — — the post-login policy's, until its groups name it —
   * `precedence`), and, for a tabbed kind, what names each profile
   * (`named.namedBy`, the applications, groups and people whose reference
   * attributes in `member.references` name it), read-only.
   *
   * @param kind - the policy kind
   * @param member - the kind's member of the policies view
   * @param t - the page's translator (#539)
   * @param state - the page's state: `policyDrafts` and `policySaveErrors`
   *   by draft key (#841)
   * @returns `{ list, add }`, each HTML
   */
  static namedProfileParts(kind, member, t, state) {
    // The selectors this kind carries (#539): the locale policy's
    // applications, the post-login policy's groups, and every ranked kind's
    // precedence. A view from before the member was published names none,
    // and means precedence alone.
    const selectors = Array.isArray(member.selectors) ? member.selectors
      : ['precedence'];
    const has = function (key) {
      return selectors.indexOf(key) >= 0;
    };
    const references = member.references || {};
    const referenced = !!(references.application || references.group ||
                          references.person);
    const tabbed = PoliciesPage.isTabbedKind(kind, member);
    const drafts = (state && state.policyDrafts) || {};
    const saveErrors = (state && state.policySaveErrors) || {};
    const listRow = function (named, prefix, key, label, placeholder) {
      return '<tr><td><label for="' + kit.esc(prefix) + key + '">' +
        t.html(label) + '</label></td><td colspan="4"><input type="text" ' +
        'id="' + kit.esc(prefix) + key + '" name="' +
        (key === 'apps' ? 'selectApplications' : 'selectGroups') +
        '" size="60" value="' +
        kit.esc((named[key === 'apps' ? 'selectApplications'
                                      : 'selectGroups'] || []).join(', ')) +
        '" placeholder="' + kit.esc(t.text(placeholder)) + '"></td></tr>';
    };
    const selectorRows = function (named, prefix) {
      return (!has('selectApplications') ? '' :
        listRow(named, prefix, 'apps', 'consolePolicies.named.applications',
                'consolePolicies.named.applicationsPlaceholder')) +
        (!has('selectGroups') ? '' :
        listRow(named, prefix, 'groups', 'consolePolicies.named.groups',
                'consolePolicies.named.groupsPlaceholder')) +
        (!has('precedence') ? '' :
        '<tr><td><label for="' +
        kit.esc(prefix) + 'precedence">' +
        t.html('consolePolicies.named.precedence') + '</label></td><td ' +
        'colspan="4"><input type="number" id="' + kit.esc(prefix) +
        'precedence" name="precedence" min="1" max="1000" value="' +
        kit.esc(named.precedence || 100) + '"> <span class="sub">' +
        t.html('consolePolicies.named.lowestApplies') + '</span></td></tr>');
    };
    const form = function (stored, prefix, adding) {
      const key = PoliciesPage.draftKeyOf(kind.id);
      const named = tabbed && adding
        ? PoliciesPage.withDraft(stored, drafts[key]) : stored;
      // A refused create (#841) is drawn on this form. The hidden field is
      // what tells a Save apart from a save of a stored profile whose name
      // the reader happened to type.
      const refused = adding ? saveErrors[key] : null;
      const refusal = refused && refused.length
        ? kit.warn(refused.map(function (one) {
          return kit.esc(one);
        }).join(' '), 'That was refused')
        : '';
      return refusal + '<form method="post" action="/admin/policies">' +
        '<input type="hidden" name="action" value="' +
        kit.esc(kind.actions[0]) + '">' +
        (adding && tabbed
          ? '<input type="hidden" name="newProfile" value="1">'
          : '') +
        (adding
          ? PoliciesPage.nameCell(prefix + 'name', 'profile',
              t.html('consolePolicies.named.name'), named.name || '',
              'administrators', 63, t)
          : '<input type="hidden" name="profile" value="' +
            kit.esc(named.name) + '">') +
        PoliciesPage.fieldHeader(t) +
        selectorRows(named, prefix) +
        named.fields.map(function (field) {
          return PoliciesPage.policyFieldRow(field, prefix, t);
        }).join('') + '</table>' +
        '<p><button>' + (adding ? t.html('consolePolicies.named.add')
          : t.html('consolePolicies.saveProfile')) +
        '</button></p></form>' +
        (adding ? ''
          : '<form method="post" action="/admin/policies" class="inline">' +
            '<input type="hidden" name="action" value="' +
            kit.esc(kind.actions[1]) + '"><input type="hidden" ' +
            'name="profile" value="' + kit.esc(named.name) + '"><button ' +
            'class="secondary">' + t.html('consolePolicies.named.remove') +
            '</button></form>');
    };
    // WHAT NAMES A NAMED PROFILE (#609, #1235), said above its form on the
    // Named policies sub-tab, so the list reads without opening a form:
    // read-only, each edited on its own page, the applications, groups and
    // people that name it (and any list the kind still keeps itself).
    const selects = function (named) {
      if (!tabbed) {
        return '';
      }
      const listed = function (values) {
        return values && values.length ? kit.codeList(values)
          : '<span class="state-none">—</span>';
      };
      const by = named.namedBy || {};
      const parts = [];
      if (has('selectApplications')) {
        parts.push(t.html('consolePolicies.named.applications') + ': ' +
                   listed(named.selectApplications));
      }
      if (has('selectGroups')) {
        parts.push(t.html('consolePolicies.named.groups') + ': ' +
                   listed(named.selectGroups));
      }
      if (references.application) {
        parts.push(t.html('consolePolicies.named.namedByApplications',
                          { attribute: references.application }) + ': ' +
                   listed(by.applications));
      }
      if (references.group) {
        parts.push(t.html('consolePolicies.named.namedByGroups',
                          { attribute: references.group }) + ': ' +
                   listed(by.groups));
      }
      if (references.person) {
        parts.push(t.html('consolePolicies.named.namedByPeople',
                          { attribute: references.person }) + ': ' +
                   listed(by.people));
      }
      return '<p class="sub">' + parts.join(' · ') + '</p>';
    };
    const blank = { name: '', selectApplications: [], selectGroups: [],
                    precedence: 100, fields: member.fields.map(function (f) {
                      return Object.assign({}, f, { value: f.default,
                                                    source: 'built-in' });
                    }) };
    const list = kit.note(referenced
        ? t.html('consolePolicies.named.noteReferenced')
        : has('precedence')
          ? t.html('consolePolicies.named.noteRanked')
          : t.html('consolePolicies.named.noteUnranked')) +
      (member.named.length ? member.named.map(function (named) {
        // The heading's id is where an application's Passkey policy card
        // links to (#609): `<kind>-profile-<name>`. A frame each
        // (`secframe`, rcbj 2026-11-16).
        return kit.frame('<h4 id="' + kit.esc(kind.id) + '-profile-' +
          kit.esc(named.name) + '">' + kit.esc(named.name) +
          (has('precedence')
          ? t.html('consolePolicies.named.precedenceOf',
            { n: String(named.precedence) }) : '') +
          '</h4>' + selects(named) +
          form(named, kind.id + '-' + named.name + '-', false) +
          '<ul>' + named.rules.map(function (rule) {
            return '<li>' + kit.esc(rule) + '</li>';
          }).join('') + '</ul>');
      }).join('') : '<p>' + t.html('consolePolicies.named.none') + '</p>');
    return { list: list, add: form(blank, kind.id + '-new-', true) };
  }

  /**
   * Draws the password policy section of /admin/policies: enforcement, the
   * save and reset forms, the current rules, the doors that enforce it, the
   * history cost, the generator and the schema.
   *
   * @param view - the policies view from adminViews.policiesView()
   * @param t - the page's translator (#539)
   * @param state - optional; the page's state: a New policy form's draft
   *   and refusal (#841)
   * @returns the section as HTML
   */
  static passwordPolicySection(view, t, state?) {
    const kind = view.kinds.filter(function (k) {
      return k.id === 'password';
    })[0];
    const pw = view.password;
    const profile = pw.profile;
    // THE DEFAULT PROFILE'S OWN PART: its problems, where it is stored, its
    // form and its rules as a person reads them.
    const defaultPart =
      PoliciesPage.policyProblems(profile, t) +

      kit.note(profile.stored
        ? t.html('consolePolicies.password.stored', { dn: profile.dn })
        : t.html('consolePolicies.password.builtIn')) +

      PoliciesPage.policyForms(kind, pw, 'pp-',
        kit.note(t.html('consolePolicies.password.checked')), t) +

      // A FRAME EACH (`secframe`, rcbj 2026-11-16): each `<h3>` block, and
      // a sub-tab's content; `body()` frames the kind's section.
      kit.frame('<h3 id="rules">' +
      t.html('consolePolicies.password.rulesHeading') + '</h3>' +
      kit.note(t.html('consolePolicies.password.rules1') +
      '<a href="/portal/password">' +
      t.html('consolePolicies.password.rulesLink') + '</a>' +
      t.html('consolePolicies.password.rules2')) +
      '<ul>' + pw.rules.map(function (rule) {
        return '<li>' + kit.esc(rule) + '</li>';
      }).join('') + '</ul>');
    // NAMED PASSWORD POLICIES (#1236): Default / Named policies / New
    // policy, the passkey policy's sub-tabs, where the kind declares them;
    // the doors, the history, the generator and the schema are reference
    // for all three, so they stay under them.
    const body = PoliciesPage.isTabbedKind(kind, pw)
      ? (function () {
        const named = PoliciesPage.namedProfileParts(kind, pw, t,
                                                     state || {});
        return kit.subTabbedPanels(kind.label, [
          { id: 'password-sub-default',
            label: t.text('consolePolicies.sub.default'),
            html: kit.frame(defaultPart) },
          { id: 'password-sub-named',
            label: t.text('consolePolicies.sub.named'),
            html: kit.frame('<h3 id="password-named">' +
              t.html('consolePolicies.named.heading') + '</h3>' +
              named.list) },
          { id: 'password-sub-new',
            label: t.text('consolePolicies.sub.new'),
            html: kit.frame('<h3>' +
              t.html('consolePolicies.named.addHeading') +
              '</h3>' + PoliciesPage.newPolicyLink('password', t)) }
        ]);
      })()
      : defaultPart;
    const out =
      '<h2 id="password">' + t.html('consolePolicies.password.heading') +
      '</h2>' +
      kit.note(t.html('consolePolicies.password.lead',
        { dn: profile.dn || ('cn=default,ou=passwordPolicies,…') })) +

      (view.enforced
        ? '<div class="ok">' + kit.esc(view.enforcement) + '</div>'
        : kit.warn(kit.esc(view.enforcement) +
          t.html('consolePolicies.password.switch') +
          '<a href="/admin/config">' +
          t.html('consolePolicies.configuration') + '</a>.')) +

      body +

      kit.frame('<h3 id="doors">' +
      t.html('consolePolicies.password.doorsHeading') + '</h3>' +
      kit.note(t.html('consolePolicies.password.doors') +
      kit.esc(pw.notDoors)) +
      '<table><tr><th>' + t.html('consolePolicies.password.door') +
      '</th><th>' + t.html('consolePolicies.password.reaches') +
      '</th></tr>' +
      pw.doors.map(function (row) {
        return '<tr><td>' + kit.esc(row.door) + '</td><td><code>' +
               kit.esc(row.via) +
          '</code></td></tr>';
      }).join('') + '</table>') +

      kit.frame('<h3 id="history">' +
      t.html('consolePolicies.password.historyHeading') + '</h3>' +
      kit.note(t.html('consolePolicies.password.history',
        { history: String(profile.history),
          ms: String((profile.history + 1) * 70) }))) +

      // The generator's module, source, pools and stopping rule are the
      // view's English, drawn as they come between the messages (#539).
      kit.frame('<h3 id="generator">' +
      t.html('consolePolicies.password.generatorHeading') + '</h3>' +
      kit.note(t.html('consolePolicies.password.generator1') +
      '<code>' + kit.esc(pw.generator.module) + '</code>' +
      (pw.generator.version ? ' ' + kit.esc(pw.generator.version) : '') +
      t.html('consolePolicies.password.generatorFrom') +
      kit.esc(pw.generator.source) +
      t.html('consolePolicies.password.generatorUsing') +
      kit.esc(pw.generator.pools.join(', ')) +
      t.html('consolePolicies.password.generatorLeaving') +
      pw.generator.excluded.map(function (one) {
        return '<code>' + kit.esc(one) + '</code>';
      }).join(t.html('consolePolicies.password.generatorAnd')) +
      t.html('consolePolicies.password.generatorUntil') +
      kit.esc(pw.generator.drawsUntil) +
      '.')) +

      kit.frame('<h3 id="schema">' + t.html('consolePolicies.schema') +
      '</h3>' +
      kit.note(t.html('consolePolicies.password.schema')) +
      PoliciesPage.policySchemaTables(pw.schema, t));
    return out;
  }

  // The save form and the reset form every kind has. The reset is its own
  // form, for the reason in the header above.
  static policyForms(kind, member, prefix, intro, t) {
    const profile = member.profile;
    const saveAction = kind.actions[0];
    const resetAction = kind.actions[1];
    const out = '<form method="post" action="/admin/policies">' +
      '<input type="hidden" name="action" value="' + kit.esc(saveAction) +
      '">' +
      '<input type="hidden" name="profile" value="' + kit.esc(profile.name) +
      '">' +
      kit.wideTable(t.text('consolePolicies.form.label',
        { kind: kind.label.toLowerCase() }),
        PoliciesPage.fieldHeader(t) +
        member.fields.map((field) => {
          return PoliciesPage.policyFieldRow(field, prefix, t);
        }).join('') +
        '<tr><td><label for="' + kit.esc(prefix) + 'description">' +
        t.html('consolePolicies.form.description') + '</label></td>' +
        '<td colspan="4"><input type="text" id="' + kit.esc(prefix) +
        'description" name="description" size="60" maxlength="1024" ' +
        'value="' + kit.esc(profile.description) + '" placeholder="' +
        kit.esc(t.text('consolePolicies.form.descriptionPlaceholder')) +
        '"></td></tr></table>') +
      '<p><button>' + t.html('consolePolicies.saveProfile') +
      '</button></p>' + (intro || '') +
      '</form>' +
      (profile.stored
        ? '<form method="post" action="/admin/policies" class="inline">' +
          '<input type="hidden" name="action" value="' +
          kit.esc(resetAction) + '"><input type="hidden" ' +
          'name="profile" value="' + kit.esc(profile.name) + '"><button ' +
          'class="secondary">' + t.html('consolePolicies.form.remove') +
          '</button></form>'
        : '');
    return out;
  }

  // The problems themselves are the view's English (errors stay English,
  // #539); only the sentence before them is a message.
  static policyProblems(profile, t) {
    return profile.problems.length
      ? kit.warn('<strong>' + t.html('consolePolicies.problems',
        { n: String(profile.problems.length) }) + '</strong> ' +
        profile.problems.map(kit.esc.bind(kit)).join(' '))
      : '';
  }

  // The header row of a profile's field table, shared by the default
  // profile's form and a named profile's (#539: one set of messages).
  // THE WAY FROM A KIND'S NEW POLICY TAB TO ITS CREATE PAGE (#1132), as
  // the Users list's is to New user: the one create form is there, its
  // required fields called out the way New user's are.
  static newPolicyLink(kindId, t) {
    return kit.createLink('/admin/policies/new?kind=' +
      encodeURIComponent(String(kindId)),
      t.html('consolePolicies.newPolicy.button'));
  }

  // A NEW POLICY'S NAME (#1132), the one field every kind's create refuses
  // without — a save with no name edits the DEFAULT policy — drawn as a
  // required field is everywhere else: outlined, starred, "required".
  static nameCell(id, name, label, value, example, max, t) {
    return '<div id="fgc-' + kit.esc(id) + '" class="fg-cell fg-required ' +
      'fg-solo"><label class="fg-name" for="' + kit.esc(id) + '">' + label +
      '</label><span class="fg-for">' + t.html('consoleKit.grid.required') +
      '</span><input type="text" id="' + kit.esc(id) + '" name="' +
      kit.esc(name) + '" pattern="[a-z0-9][a-z0-9-]{0,' + max + '}" ' +
      'required aria-required="true" value="' + kit.esc(value) +
      '" placeholder="' + kit.esc(example) + '"></div>';
  }

  /**
   * Draws Directory → Policies → New policy (#1132) from the answer of
   * `GET /admin-api/policies/new` and, as `policies`, the policies view:
   * with `kind`, that kind's create form, its required fields called out
   * as New user's are; without one, the kinds to choose from.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer, with `policies`, and `state` after a refused
   *   create
   * @returns the body as HTML
   */
  static newPolicyBody(ctx, json) {
    const t = ctx.t;
    const view = json.policies || {};
    const kind = (view.kinds || []).filter(function (one) {
      return one.id === json.kind;
    })[0];
    if (!kind) {
      return kit.frame(kit.note(t.html('consolePolicies.newPolicy.choose')) +
        '<ul>' + (json.kinds || []).map(function (one) {
          return '<li><a href="/admin/policies/new?kind=' +
            kit.esc(encodeURIComponent(String(one.id))) + '">' +
            kit.esc(one.label) + '</a></li>';
        }).join('') + '</ul>');
    }
    // WHICH FIELDS ARE REQUIRED is the answer's: each of the kind's fields
    // the save refuses without is marked, where its row is drawn.
    const required = {};
    (json.createFields || []).forEach(function (one) {
      required[one.name] = !!one.required;
    });
    const member = Object.assign({}, view[kind.id] || {});
    member.fields = (member.fields || []).map(function (field) {
      return Object.assign({}, field, { required: !!required[field.key] });
    });
    const marked = Object.assign({}, view);
    marked[kind.id] = member;
    const state = json.state || {};
    let form;
    if (kind.id === 'authn') {
      form = PoliciesPage.namedAuthnPoliciesSection(member, t, state).add;
    } else if (kind.id === 'attributes') {
      form = PoliciesPage.attributePolicySection(marked, t, state, true);
    } else {
      form = PoliciesPage.namedProfileParts(kind, member, t, state).add;
    }
    const names = (json.createFields || []).filter(function (one) {
      return one.required && (member.fields || []).every(function (field) {
        return field.key !== one.name || field.type !== 'bool';
      });
    }).map(function (one) {
      const field = (member.fields || []).filter(function (row) {
        return row.key === one.name;
      })[0];
      return { required: true,
               label: field ? kit.esc(field.label)
                 : t.html('consolePolicies.named.name') };
    });
    return '<h2>' + kit.esc(kind.label) + '</h2>' +
      kit.note(t.html('consolePolicies.generic.governs') +
        kit.esc(kind.governs)) +
      kit.frame(kit.requiredNote(names, t) + form);
  }

  static fieldHeader(t) {
    return '<table><tr><th>' + t.html('consolePolicies.field.rule') +
      '</th><th>' + t.html('consolePolicies.field.value') + '</th><th>' +
      t.html('consolePolicies.field.attribute') + '</th>' +
      '<th>' + t.html('consolePolicies.field.builtInDefault') + '</th><th>' +
      t.html('consolePolicies.field.source') + '</th></tr>';
  }

  static policySchemaTables(schema, t) {
    const out = '<table><tr><th>' +
      t.html('consolePolicies.schemaTable.objectClass') + '</th><th>' +
      t.html('consolePolicies.schemaTable.whatItIs') + '</th></tr>' +
      schema.objectClasses.map((row) => {
        return '<tr><td><code>' + kit.esc(row.name) + '</code></td><td>' +
          kit.esc(row.what) + '</td></tr>';
      }).join('') + '</table>' +
      '<table><tr><th>' + t.html('consolePolicies.field.attribute') +
      '</th><th>' + t.html('consolePolicies.schemaTable.on') + '</th><th>' +
      t.html('consolePolicies.schemaTable.whatItHolds') + '</th></tr>' +
      schema.attributes.map((row) => {
        return '<tr><td><code>' + kit.esc(row.name) +
               '</code></td><td>' +
               t.html('consolePolicies.schemaTable.theProfile') + '</td><td>' +
               kit.esc(row.what) +
               '</td></tr>';
      }).join('') +
      (schema.personAttributes || []).map((row) => {
        return '<tr><td><code>' + kit.esc(row.name) + '</code></td><td>' +
          t.html('consolePolicies.schemaTable.aPerson') + '</td><td>' +
          kit.esc(row.what) + '</td></tr>';
      }).join('') + '</table>';
    return out;
  }

  // ---------------------------------------------------------------------------
  // /admin/policies (2026-09-12) — DIRECTORY → POLICIES, and the PASSWORD
  // POLICY is the first kind of policy on it.
  //
  // ONE COMPUTATION, TWO RENDERINGS: `adminViews.policiesView()` is the
  // model, this route draws it, and `GET /admin-api/policies` hands the same
  // model back. The writes are `adminActions.policiesAction()`,
  // which `POST /admin-api/policies/{action}` calls too — rule 7 by
  // construction.
  //
  // **THE FORM CARRIES EVERY FIELD**, because a save replaces the whole
  // profile. A yes/no pair posts TRUE or FALSE, and No is checked when the
  // answer is no. The action is told it came from the console so that a
  // pair which posts nothing — a disabled control — reads as "no" here and
  // as a refusal from an API caller that forgot one.
  //
  // **THE RESET IS ITS OWN FORM, NOT A SECOND BUTTON IN THE SAVE FORM**, for
  // `/admin/users/new`'s reason: two submit buttons named `action` make
  // `form.elements.action` a RadioNodeList whose value is empty, and the
  // console suite finds every form it presses by the action it posts.
  // ---------------------------------------------------------------------------
  //
  // **ONE ROW RENDERER FOR EVERY KIND (#64)**, told the id prefix of its form
  // (`pp-` for the password policy, as the console suite finds it). A field
  // the view marks `disabled` — an email mechanism in a realm that cannot send
  // mail — is drawn DISABLED WITH THE REASON BESIDE IT, `configRow()`'s
  // pattern, rather than left out: a control that vanished would read as a
  // mechanism this service does not have.
  /**
   * Draws one field of a policy profile form as a table row: its control,
   * attribute, built-in default and source.
   *
   * A field the view marks disabled is drawn disabled with its reason.
   *
   * @param field - the field from the policies view
   * @param prefix - the id prefix of the form (defaults to "pp-")
   * @param t - the page's translator (#539)
   * @returns the table row as HTML
   */
  static policyFieldRow(field, prefix, t) {
    const id = String(prefix || 'pp-') + field.key;
    const hint = kit.tip(field.what, Infinity);
    const off = field.disabled ? ' disabled' : '';
    let control;
    if (field.type === 'bool') {
      // A YES AND A NO, AND ONE IS ALWAYS CHECKED (#1132). An unticked
      // checkbox used to mean "no", which reads as nothing chosen. No is
      // checked when the value is not yes. The pair posts TRUE or FALSE.
      const yes = field.value === true ||
        /^(true|on|1|yes)$/i.test(String(field.value || ''));
      const radio = function (suffix, value, label, checked) {
        return '<label class="fg-radio"><input type="radio" id="' +
          kit.esc(id + suffix) + '" name="' + kit.esc(field.key) +
          '" value="' + value + '"' + (checked ? ' checked' : '') + off +
          hint + '> ' + kit.esc(label) + '</label>';
      };
      // A ROW THAT FOLLOWS ANOTHER WHILE UNSET (#2031) has a third choice,
      // checked while it follows; it posts FOLLOW, which keeps it so.
      const following = !!field.following;
      control = radio('', 'TRUE', t.text('consolePolicies.yes'),
                      yes && !following) +
        ' ' + radio('-no', 'FALSE', t.text('consolePolicies.no'),
                    !yes && !following) +
        (field.follows
          ? ' ' + radio('-follow', 'FOLLOW',
              t.text('consolePolicies.follows',
                     { row: String(field.followsLabel || field.follows) }),
              following)
          : '') +
        (field.disabled
          ? ' <span class="off">' + kit.esc(field.disabledWhy) + '</span>'
          : '');
    } else if (field.type === 'enum') {
      control = '<select id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '"' + off + hint + '>' +
        (field.values || []).map((value) => {
          return '<option value="' + kit.esc(value) + '"' +
            (String(field.value) === String(value) ? ' selected' : '') +
            '>' + kit.esc(value) + '</option>';
        }).join('') + '</select>';
    } else if (field.type === 'attributes' || field.type === 'text') {
      // A LIST OF ATTRIBUTES, OR A LABEL (#533), typed.
      control = '<input type="text" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" value="' + kit.esc(field.value) + '"' + off +
        // `{provider}` and `{kind}` are literal braces a message cannot hold
        // (#539), so they are drawn here between two messages.
        hint + '> <span class="sub">' + (field.type === 'text'
          ? t.html('consolePolicies.field.textBefore') + '{provider}' +
            t.html('consolePolicies.field.textAnd') + '{kind}' +
            t.html('consolePolicies.field.textAfter')
          : t.html('consolePolicies.field.attributes')) + '</span>';
    } else if (field.type === 'clientRules') {
      // THE CLIENT RULES (#1112), typed: `<browser> on <system>` with `;`
      // between rules. The save says what it could not read.
      control = '<input type="text" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" value="' + kit.esc(field.value) + '"' + off +
        ' size="60" maxlength="1200"' + hint + '> <span class="sub">' +
        t.html('consolePolicies.field.clientRules') + '</span>';
    } else if (field.type === 'locale') {
      // A BCP 47 LANGUAGE TAG (#539), typed: any tag is a locale, and the
      // save says whether it is well-formed.
      control = '<input type="text" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" value="' + kit.esc(field.value) + '"' + off +
        ' maxlength="64"' + hint + '> <span class="sub">' +
        t.html('consolePolicies.field.locale') + '</span>';
    } else if (field.type === 'attribute') {
      // A DIRECTORY ATTRIBUTE NAME, or empty (#532).
      control = '<input type="text" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" value="' + kit.esc(field.value) + '"' + off +
        hint + '> <span class="sub">' +
        t.html('consolePolicies.field.attributeName') + '</span>';
    } else if (field.type === 'list' && (field.values || []).length) {
      // AN ORDERED LIST FROM A CLOSED SET IS PICKED, NOT TYPED (2026-12-08,
      // rcbj: "I don't want people to have to know the algorithm
      // identifiers"). The settings pages' ordered choice (2026-10-01,
      // `SettingsForms.orderedChoiceControl()`): a box per value and a
      // number for its place, so the order #531 kept a text box for is
      // still said. `chosenListControl()` draws it and the runtime folds
      // it back into the one value the save takes
      // (`ConsoleRuntime.foldChosenLists()`), so the operation and its
      // model are unchanged.
      control = PoliciesPage.chosenListControl(field, id, off, t);
    } else if (field.type === 'list') {
      // AN ORDERED LIST (#531) WITH NO CLOSED SET: typed, comma-separated,
      // or `none`. No kind declares one today. A row whose empty list is
      // the REALM'S (#940, `registrationAlgorithms`) says `realm` instead.
      control = '<input type="text" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" value="' + kit.esc(field.value) + '"' + off +
        hint + '> <span class="sub">' +
        t.html('consolePolicies.field.listFrom') +
        kit.esc((field.values || []).join(', ')) +
        t.html(field.empty === 'realm' ? 'consolePolicies.field.listOrRealm'
                                       : 'consolePolicies.field.listOrNone') +
        '</span>';
    } else {
      control = '<input type="number" id="' + kit.esc(id) + '" name="' +
        kit.esc(field.key) + '" min="' + kit.esc(field.min) + '" max="' +
        kit.esc(field.max) +
        '" step="1" required value="' + kit.esc(field.value) + '"' + off +
        hint + '> <span class="sub">' + kit.esc(field.unit) + '</span>';
    }
    // A FIELD A NEW POLICY'S SAVE REFUSES WITHOUT (#1132), on New policy's
    // page: the row outlined, the name starred and "required" said, as a
    // field grid cell is. A yes/no pair always has one checked — No when
    // the answer is no — so a boolean is never marked.
    const marked = !!field.required && field.type !== 'bool';
    return '<tr' + (marked ? ' class="fg-required-row"' : '') +
      '><td><label for="' + kit.esc(id) + '"' + hint + '>' +
      kit.esc(field.label) +
      '</label>' + (marked ? '<span class="fg-for">' +
        t.html('consoleKit.grid.required') + '</span>' : '') +
      '</td><td>' + control + '</td>' +
      '<td><code>' + kit.esc(field.attribute) + '</code></td>' +
      '<td>' + kit.esc(field.type === 'bool'
        ? (field.default ? t.text('consolePolicies.yes')
                         : t.text('consolePolicies.no'))
        : String(field.default)) +
                                                '</td>' +
      '<td class="' + (field.source === 'directory' ||
                       field.source === 'floored' ? '' : 'state-none') +
      '">' +
      kit.esc(field.source === 'directory'
        ? t.text('consolePolicies.field.thisProfile')
        : field.source === 'floored'
          ? t.text('consolePolicies.field.flooredProfile')
        : field.source === 'default realm'
          ? t.text('consolePolicies.field.defaultRealmProfile')
          : t.text('consolePolicies.field.builtIn')) +
      '</td></tr>';
  }

  /**
   * Draws a policy's ordered list from a closed set as a table of boxes
   * and order numbers: the chosen values first, in their order, then the
   * rest in the set's own order. Ticking none is the row's empty word
   * (`none`, or `realm` for a list whose empty is the realm's), which the
   * marker field carries.
   *
   * @param field - the policy field (`key`, `value`, `values`, `empty`)
   * @param id - the id the row's label points at, given to the first box
   * @param off - ` disabled` where the field may not be changed, or ''
   * @param t - the page's translator
   * @returns the control as HTML
   */
  static chosenListControl(field: any, id: string, off: string,
                           t: any): string {
    const empty = String(field.empty || 'none');
    const values: string[] = (field.values || []).map(String);
    const text = String(field.value === undefined || field.value === null
      ? '' : field.value).trim();
    const chosen = (text.toLowerCase() === empty ? [] : text.split(/[\s,]+/))
      .filter(function (one: string) {
        return one !== '' && values.indexOf(one) >= 0;
      })
      .filter(function (one: string, at: number, all: string[]) {
        return all.indexOf(one) === at;
      });
    const rest = values.filter(function (one: string) {
      return chosen.indexOf(one) < 0;
    });
    const key = String(field.key);
    const rows = chosen.concat(rest).map(function (value: string, n: number) {
      return '<tr><td><input type="checkbox" name="' +
        kit.esc(key + '.choose.' + value) + '" value="1"' +
        (n === 0 ? ' id="' + kit.esc(id) + '"' : '') +
        (chosen.indexOf(value) >= 0 ? ' checked' : '') + off +
        ' aria-label="' + kit.esc(t.text('consolePolicies.field.chooseValue',
          { value: value })) + '"></td>' +
        '<td><input type="number" name="' +
        kit.esc(key + '.order.' + value) + '" value="' + (n + 1) +
        '" min="1" max="' + values.length + '" step="1" class="rank"' + off +
        ' aria-label="' + kit.esc(t.text('consolePolicies.field.orderOf',
          { value: value })) + '"></td>' +
        '<td><code>' + kit.esc(value) + '</code></td></tr>';
    }).join('');
    return '<input type="hidden" name="' + kit.esc(key + '.chosen') +
      // Disabled with the boxes: a disabled field posts nothing, so the
      // runtime folds nothing and the save sees the field absent, as the
      // disabled text box it replaced did.
      '" value="' + kit.esc(empty) + '"' + off + '>' +
      '<table class="cfg-ordered"><tr><th>' +
      t.html('consolePolicies.field.choose') + '</th><th>' +
      t.html('consolePolicies.field.order') + '</th><th>' +
      t.html('consolePolicies.field.value') + '</th></tr>' + rows +
      '</table><span class="sub">' + t.html('consolePolicies.field.chooseNote') +
      ' ' + t.html(empty === 'realm' ? 'consolePolicies.field.chooseNoneRealm'
                                     : 'consolePolicies.field.chooseNoneEmpty') +
      '</span>';
  }
}

export = PoliciesPage;
