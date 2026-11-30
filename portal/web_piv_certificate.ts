// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_piv_certificate.ts
//
// ===========================================================================
// THE PIV TAB OPENS THE CONSOLE'S CERTIFICATE DETAILS DIALOG (#2302).
//
// Each certificate in *Your PIV certificates* (`web_tokens.ts`) links its
// subject with `data-piv-cert="<serial>"`. A click asks
// `GET /account-api/tokens/certificate?serial=`, which describes only a PIV
// certificate on the caller's own entry, and draws the answer with the
// console's own renderer (`admin-ui/web_certificate_dialog.ts`), so a person
// sees exactly what an administrator sees for that certificate. Two things
// differ from the console, both because the portal is not the console:
//
//   * THE CHAIN'S LINKS ARE TEXT. The console opens each certificate in the
//     chain; the authorities above a person's certificate are not on their
//     entry, so the portal's door would answer each with a 404.
//   * CLOSING IS IN PLACE. The console closes by going back to the page; the
//     portal's page is drawn in the browser, so the X and Close remove the
//     dialog and nothing is fetched again.
//
// The dialog's style is the console's (`CertificateDialogView.CSS`), served
// in the portal's stylesheet; its words are the console's two catalogs,
// which `/account-api/locale` sends with the portal's.
// ===========================================================================

import CertificateDialogView = require('../admin-ui/web_certificate_dialog');
import WebSafeDom = require('../common/web_safe_dom');

type Json = any;

class PivCertificateDialog {
  /**
   * Wires every `[data-piv-cert]` link in the document.
   *
   * @param doc - the document
   * @param api - `(path) => Promise<answer>`, the runtime's own token
   * @param t - the page's translator
   * @param pagePath - the page the dialog is drawn over
   * @returns nothing
   */
  static wire(doc: Json, api: (path: string) => Promise<Json>, t: Json,
              pagePath: string): void {
    PivCertificateDialog.bind(doc, api, t, pagePath, 'a[data-piv-cert]',
      function (link: Json): string {
        return '/account-api/tokens/certificate?serial=' +
          encodeURIComponent(String(link.getAttribute('data-piv-cert') ||
                                    ''));
      });
    // The S/MIME certificate names its own door. The dialog is the same.
    PivCertificateDialog.bind(doc, api, t, pagePath, 'a[data-cert-href]',
      function (link: Json): string {
        return String(link.getAttribute('data-cert-href') || '');
      });
  }

  /**
   * Wires one set of links to the path each one names.
   *
   * @param doc - the document
   * @param api - the runtime's API call
   * @param t - the page's translator
   * @param pagePath - the page the dialog is drawn over
   * @param selector - which links
   * @param pathOf - the account-API path a link asks
   * @returns nothing
   */
  static bind(doc: Json, api: (path: string) => Promise<Json>, t: Json,
              pagePath: string, selector: string,
              pathOf: (link: Json) => string): void {
    const links = doc && doc.querySelectorAll
      ? doc.querySelectorAll(selector) : [];
    for (let i = 0; i < links.length; i++) {
      const link = links[i];
      link.addEventListener('click', function (event: Json): void {
        if (event && typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        PivCertificateDialog.openPath(doc, api, t, pagePath, pathOf(link));
      });
    }
  }

  /**
   * Fetches one certificate's details and draws the dialog over the page.
   *
   * @param doc - the document
   * @param api - the runtime's API call
   * @param t - the page's translator
   * @param pagePath - the page the dialog is drawn over
   * @param serial - the certificate's serial
   * @returns a promise that settles once the dialog is drawn
   */
  static open(doc: Json, api: (path: string) => Promise<Json>, t: Json,
              pagePath: string, serial: string): Promise<void> {
    return PivCertificateDialog.openPath(doc, api, t, pagePath,
      '/account-api/tokens/certificate?serial=' + encodeURIComponent(serial));
  }

  /**
   * Fetches one certificate's details and draws the dialog over the page.
   *
   * @param doc - the document
   * @param api - the runtime's API call
   * @param t - the page's translator
   * @param pagePath - the page the dialog is drawn over
   * @param path - the account-API path
   * @returns a promise that settles once the dialog is drawn
   */
  static openPath(doc: Json, api: (path: string) => Promise<Json>, t: Json,
                  pagePath: string, path: string): Promise<void> {
    return Promise.resolve(api(path))
      .then(function (answer: Json): void {
        // `apiJson` resolves to `{ status, json }`, as the delegate search
        // reads it, and to null when a sign-in began. The dialog reads
        // `ok` on the details view. The envelope has no `ok`, so every
        // certificate drew "Certificate not available".
        if (!answer) {
          return;
        }
        PivCertificateDialog.draw(doc, t, pagePath,
          PivCertificateDialog.viewOf(answer));
      }, function (e: Json): void {
        PivCertificateDialog.draw(doc, t, pagePath, {
          ok: false, errors: [String((e && e.message) || e)] });
      });
  }

  /**
   * The details view inside an account-API answer.
   *
   * @param answer - `{ status, json }`, a bare details view, or null
   * @returns the view the dialog draws
   */
  static viewOf(answer: Json): Json {
    if (answer && answer.status !== undefined &&
        Object.prototype.hasOwnProperty.call(answer, 'json')) {
      return answer.json || {
        ok: false, errors: ['The certificate could not be opened.'] };
    }
    return answer || {
      ok: false, errors: ['The certificate could not be opened.'] };
  }

  /**
   * Draws a details view as the console's dialog, in place.
   *
   * @param doc - the document
   * @param t - the page's translator
   * @param pagePath - the page the dialog is drawn over
   * @param view - the details view, or a refusal
   * @returns nothing
   */
  static draw(doc: Json, t: Json, pagePath: string, view: Json): void {
    PivCertificateDialog.close(doc);
    const holder = doc.createElement('div');
    holder.id = 'piv-certificate-dialog';
    // The renderer escapes every value it draws (`kit.esc`); this is its
    // output, put in through the portal's one door for markup.
    WebSafeDom.render(holder,
                      CertificateDialogView.dialog(pagePath, view, '', t));
    const chainLinks = holder.querySelectorAll('a.certdlg-open');
    for (let i = 0; i < chainLinks.length; i++) {
      const text = doc.createElement('span');
      text.textContent = chainLinks[i].textContent;
      chainLinks[i].parentNode.replaceChild(text, chainLinks[i]);
    }
    const shut = function (event: Json): void {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
      }
      PivCertificateDialog.close(doc);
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
   * Removes the dialog, if one is drawn.
   *
   * @param doc - the document
   * @returns nothing
   */
  static close(doc: Json): void {
    const open = doc.getElementById('piv-certificate-dialog');
    if (open && open.parentNode) {
      open.parentNode.removeChild(open);
    }
  }
}

export = PivCertificateDialog;
