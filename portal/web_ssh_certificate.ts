// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_ssh_certificate.ts
//
// ===========================================================================
// THE SSH TAB OPENS A CERTIFICATE FROM THE ROW.
//
// An SSH user certificate is an OpenSSH line, not an X.509 certificate, and
// the list (`SshUserCa.view()`) deliberately does not carry that line. The
// row already holds everything the dialog shows — serial, key type,
// fingerprint, principals, when it was issued and when it expires, which
// authority signed it, whether the key was on hardware, and whether it was
// revoked — so a click reads `data-ssh-cert` and draws it. Nothing is
// fetched. The dialog uses the console's certificate-dialog style, which
// the portal's stylesheet already serves, and the console's Close words.
// ===========================================================================

import kit = require('./web_portal_kit');
import WebSafeDom = require('../common/web_safe_dom');

type Json = any;

class SshCertificateDialog {
  /**
   * Wires every `[data-ssh-cert]` link in the document.
   *
   * @param doc - the document
   * @param t - the page's translator
   * @returns nothing
   */
  static wire(doc: Json, t: Json): void {
    const links = doc && doc.querySelectorAll
      ? doc.querySelectorAll('a[data-ssh-cert]') : [];
    for (let i = 0; i < links.length; i++) {
      const link = links[i];
      link.addEventListener('click', function (event: Json): void {
        if (event && typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        let view: Json = null;
        try {
          view = JSON.parse(String(link.getAttribute('data-ssh-cert') ||
                                   ''));
        } catch (e) {
          // The attribute is the row's own JSON. A row that is not JSON
          // still opens the dialog, which says the certificate could not
          // be read. There is no logger in the browser bundle.
          view = null;
        }
        SshCertificateDialog.draw(doc, t, view);
      });
    }
  }

  /**
   * One row of the dialog.
   *
   * @param label - the row's name, already HTML
   * @param value - the row's value, already HTML
   * @returns the HTML
   */
  static row(label: string, value: string): string {
    return '<tr><th>' + label + '</th><td>' + value + '</td></tr>';
  }

  /**
   * Draws one certificate over the page, or replaces the one already open.
   *
   * @param doc - the document
   * @param t - the page's translator
   * @param view - the row, or null where it could not be read
   * @returns nothing
   */
  static draw(doc: Json, t: Json, view: Json): void {
    SshCertificateDialog.close(doc);
    const holder = doc.createElement('div');
    holder.id = 'ssh-certificate-dialog';
    WebSafeDom.render(holder, SshCertificateDialog.html(t, view));
    const shut = function (event: Json): void {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
      }
      SshCertificateDialog.close(doc);
    };
    const x = holder.querySelector('.certdlg-x');
    if (x) {
      x.addEventListener('click', shut);
    }
    const form = holder.querySelector('.certdlg-foot form');
    if (form) {
      form.addEventListener('submit', shut);
    }
    doc.body.appendChild(holder);
  }

  /**
   * The dialog's markup.
   *
   * @param t - the page's translator
   * @param view - the row
   * @returns the HTML
   */
  static html(t: Json, view: Json): string {
    const ok = !!(view && view.serialHex);
    const title = ok ? t.text('portalTokens.tk.ssh.details')
                     : 'Certificate not available';
    let body = '';
    if (!ok) {
      body = '<p class="certdlg-bad">The certificate could not be opened.' +
        '</p>';
    } else {
      const principals = [].concat(view.principals || []).map(function (
          one: Json): string {
        return kit.esc(String(one));
      }).join(', ');
      body = '<table><tbody>' +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.serial'),
                                 '<code>' + kit.esc(view.serialHex) +
                                 '</code>') +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.key'),
          kit.esc(view.keyType) + (view.hardwareBound
            ? ' (' + t.html('portalTokens.tk.ssh.hardware') + ')' : '')) +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.fingerprint'),
                                 '<code>' + kit.esc(view.keyFingerprint) +
                                 '</code>') +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.principals'),
                                 principals || '—') +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.issued'),
                                 view.issuedAt ? t.date(view.issuedAt) : '—') +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.expires'),
          (view.notAfter ? t.date(view.notAfter) : '—') +
          (view.revoked
            ? ' (' + t.html('portalTokens.tk.ssh.revoked') +
              (view.revokedAt ? ' ' + t.date(view.revokedAt) : '') + ')'
            : '')) +
        SshCertificateDialog.row(t.html('portalTokens.tk.ssh.authority'),
                                 '<code>' + kit.esc(view.authority) +
                                 '</code>') +
        '</tbody></table>';
    }
    const close = t.text('consoleCertificateDialog.close');
    const closeLabel = t.text('consoleCertificateDialog.closeLabel');
    return '<div class="certdlg-backdrop" id="ssh-certificate-details" ' +
      'data-outside-tabs>' +
      '<div class="certdlg" role="dialog" aria-modal="true" ' +
      'aria-labelledby="ssh-certdlg-title">' +
      '<div class="certdlg-head"><h2 id="ssh-certdlg-title">' +
      kit.esc(title) + '</h2><a class="certdlg-x" href="#tk-ssh" ' +
      'aria-label="' + kit.esc(closeLabel) + '" title="' +
      kit.esc(close) + '">&times;</a></div>' +
      '<div class="certdlg-body">' + body + '</div>' +
      '<div class="certdlg-foot"><form method="get" action="#tk-ssh">' +
      '<button type="submit" autofocus>' + kit.esc(close) +
      '</button></form></div></div></div>';
  }

  /**
   * Removes the dialog, if one is drawn.
   *
   * @param doc - the document
   * @returns nothing
   */
  static close(doc: Json): void {
    const open = doc.getElementById('ssh-certificate-dialog');
    if (open && open.parentNode) {
      open.parentNode.removeChild(open);
    }
  }
}

export = SshCertificateDialog;
