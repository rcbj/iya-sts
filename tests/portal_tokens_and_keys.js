// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_tokens_and_keys.js
//
// ===========================================================================
// THE PORTAL'S TOKENS AND KEYS PAGE (#2053).
//
// One page, a tab per kind a person registers, in the console's order
// (#2052), each tab the existing portal card rather than a copy, and an SSH
// tab over `/account-api/ssh/*`. In process, against the renderers and the
// runtime's two pure parts:
//
//   1. the page is in the bundle and the column, drawn from its own GET, and
//      composes the MFA, OpenPGP and SSH operations;
//   2. the six tabs are drawn in order, the first shown while none is named;
//   3. each tab is the existing card: its forms post where the card's own
//      page posts, and the runtime's `members` maps each back to its tab;
//   4. the SSH tab lists, revokes and issues, and shows an issued
//      certificate once;
//   5. a list and a number in a form reach the API typed (`typedFields`).
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'portal_tokens_and_keys',
  level: process.env.LOG_LEVEL || 'info' });

const T = {
  html: function (key) {
    return key;
  },
  text: function (key) {
    return key;
  },
  has: function () {
    return true;
  },
  date: String,
  locale: 'en', lang: 'en', dir: 'ltr'
};

module.exports = {
  name: 'portal tokens and keys',
  describe: 'the portal\'s Tokens and keys page (#2053): a tab per kind, ' +
            'each the existing card, and SSH user certificates',
  run: async function (t) {
    log.debug('Entering run().');
    const Page = require('../portal/web_tokens_and_keys');
    const PortalPages = require('../portal/web_portal_pages');
    const PortalRuntime = require('../portal/web_portal_runtime');
    const TokensPages = require('../portal/web_tokens');
    const MfaPages = require('../portal/web_mfa');

    t.log.info('=== 1. the page ===');
    const row = PortalPages.find('/portal/tokens-and-keys');
    t.check(!!row && row.operation === '/account-api/tokens-and-keys' &&
            row.compose.mfa === '/account-api/mfa' &&
            row.compose.openpgp === '/account-api/openpgp' &&
            row.compose.ssh === '/account-api/ssh/certificates',
            '1. /portal/tokens-and-keys is drawn from its own GET and ' +
            'composes the three others', JSON.stringify(row || null));

    t.log.info('=== 2. six tabs ===');
    const view = {
      tokens: [], piv: { profiles: ['piv-auth'] }, escrowed: [],
      mfa: { hotp: {}, yubiotp: {} },
      openpgp: { key: null },
      ssh: { certificates: [{ serialHex: '0a', keyType: 'ssh-ed25519',
        keyFingerprint: 'SHA256:x', principals: ['erin'],
        issuedAt: '2026-11-23T00:00:00Z', notAfter: '2026-11-23T00:05:00Z',
        hardwareBound: false, authority: 'classical', revoked: false,
        revokedAt: '' }],
             lifetimes: { softwareSeconds: 300, hardwareSeconds: 3600 } }
    };
    const ctx = { t: T, query: {}, me: { user: { username: 'erin' } } };
    const html = Page.render(view, ctx);
    const ids = ['tk-hardware-tokens', 'tk-oath-tokens', 'tk-yubiotp',
                 'tk-piv', 'tk-ssh', 'tk-openpgp'];
    const links = ids.map(function (id) {
      return html.indexOf('href="#' + id + '"');
    });
    t.check(links.every(function (n, i) {
      return n >= 0 && (i === 0 || n > links[i - 1]);
    }) && html.indexOf('<section class="ptabpanel first" id="' + ids[0] +
                       '">') >= 0,
            '2. the six tabs in the console\'s order, the first shown by ' +
            'default', JSON.stringify(links));

    t.log.info('=== 3. the existing cards ===');
    t.check(html.indexOf(TokensPages.heldCard(view, T)) >= 0 &&
            html.indexOf(TokensPages.claimCard(T)) >= 0 &&
            html.indexOf(TokensPages.enrolCard(view, T)) >= 0 &&
            html.indexOf(MfaPages.hotpCard(view.mfa, T)) >= 0 &&
            html.indexOf(MfaPages.yubiCard(view.mfa, T)) >= 0,
            '3. each tab is the card its page used to draw');
    const actions = (html.match(/<form[^>]*action="([^"]+)"/g) || [])
      .map(function (f) { return /action="([^"]+)"/.exec(f)[1]; });
    const members = row.members || {};
    t.check(actions.length > 0 && actions.every(function (a) {
      return Object.prototype.hasOwnProperty.call(members, a);
    }) && members['/portal/tokens'] === '' &&
            members['/portal/mfa'] === 'mfa' &&
            members['/portal/openpgp'] === 'openpgp',
            '3. every form posts where its card always did, and each post ' +
            'path has the tab its answer goes back to',
            JSON.stringify({ actions: actions, members: members }));

    t.log.info('=== 4. SSH ===');
    t.check(html.indexOf('action="/portal/ssh/revoke"') >= 0 &&
            html.indexOf('name="serialHex" value="0a"') >= 0 &&
            html.indexOf('action="/portal/ssh" data-array="principals" ' +
                         'data-integer="lifetimeS"') >= 0 &&
            html.indexOf('name="principals" required maxlength="1024" ' +
                         'value="erin"') >= 0,
            '4. the SSH tab lists with Revoke and issues, the person\'s uid ' +
            'the default principal');
    const issued = Page.render(Object.assign({}, view, { sshAnswer: {
      ok: true, certificate: 'ssh-ed25519-cert-v01@openssh.com AAAA',
      serialHex: '0b' } }), ctx);
    t.check(issued.indexOf('id="ssh-issued"') >= 0 &&
            issued.indexOf('ssh-ed25519-cert-v01@openssh.com AAAA') >= 0 &&
            html.indexOf('id="ssh-issued"') < 0,
            '4. an issued certificate is shown once, from the answer');
    t.check(/<table class="sshcerts">/.test(html) &&
            /<th class="serial">/.test(html) &&
            /class="piv-cert-open" data-ssh-cert="/.test(html) &&
            /&quot;serialHex&quot;:&quot;0a&quot;/.test(html),
            '4. the serial opens the certificate, in a wide column');
    t.check(html.indexOf('portalTokens.tk.ssh.hardware') < 0,
            '4. a key that is not on hardware does not say so');
    const sshFile = /<input type="file" id="ssh-key-file"[^>]*>/.exec(html);
    t.check(!!sshFile && /accept="\.pub,\.txt"/.test(sshFile[0]) &&
            /data-pem-kind="openssh-public"/.test(sshFile[0]) &&
            !/\sname="/.test(sshFile[0]) &&
            /id="ssh-key"[^>]*spellcheck="false"/.test(html),
            '4. the public key box has a file chooser and sends no file',
            sshFile && sshFile[0]);
    t.check(html.indexOf('ssh-issued-download') < 0 &&
            /id="ssh-issued-download" download="ssh-user-cert\.pub" href="data:text\/plain/
              .test(issued) && issued.indexOf('ssh-issued-pqc-download') < 0,
            '4. the certificate just issued is a text download, and only ' +
            'then');
    const pqcIssued = Page.render(Object.assign({}, view, { sshAnswer: {
      ok: true, certificate: 'ssh-ed25519-cert-v01@openssh.com AAAA',
      pqcCertificate: 'ssh-mldsa-65-cert-v01@openssh.com BBBB' } }), ctx);
    t.check(/id="ssh-issued-pqc-download" download="ssh-user-cert-pqc\.pub"/
              .test(pqcIssued),
            '4. a post-quantum sibling has its own download');
    const SshDialog = require('../portal/web_ssh_certificate');
    const dialog = SshDialog.html(T, {
      serialHex: '0a', keyType: 'ssh-ed25519', keyFingerprint: 'SHA256:x',
      principals: ['erin'], issuedAt: '2026-11-23T00:00:00Z',
      notAfter: '2026-11-23T00:05:00Z', authority: 'classical',
      hardwareBound: true, revoked: true,
      revokedAt: '2026-11-23T00:01:00Z' });
    const plain = SshDialog.html(T, {
      serialHex: '0a', keyType: 'ssh-ed25519', hardwareBound: false,
      revoked: false });
    t.check(/id="ssh-certificate-details"/.test(dialog) &&
            /portalTokens\.tk\.ssh\.hardware/.test(dialog) &&
            /portalTokens\.tk\.ssh\.revoked/.test(dialog) &&
            plain.indexOf('portalTokens.tk.ssh.hardware') < 0 &&
            plain.indexOf('portalTokens.tk.ssh.revoked') < 0,
            '4. the dialog shows hardware and revocation only when set');
    const refused = Page.render(Object.assign({}, view, {
      ssh: { ok: false, refused: true } }), ctx);
    t.check(refused.indexOf('portalTokens.tk.unavailable') >= 0,
            '4. a member that refused is a note on its tab');

    t.log.info('=== 5. typed fields ===');
    const form = { getAttribute: function (name) {
      return { 'data-array': 'principals',
               'data-integer': 'lifetimeS' }[name] || null;
    } };
    const fields = { principals: 'erin, admins', lifetimeS: '600',
                     publicKey: 'ssh-ed25519 AAAA' };
    PortalRuntime.typedFields(form, fields);
    const empty = { principals: 'erin', lifetimeS: '' };
    PortalRuntime.typedFields(form, empty);
    t.check(JSON.stringify(fields.principals) === '["erin","admins"]' &&
            fields.lifetimeS === 600 &&
            fields.publicKey === 'ssh-ed25519 AAAA' &&
            JSON.stringify(empty) === '{"principals":["erin"]}',
            '5. a list and a number reach the operation typed, an empty ' +
            'number left out', JSON.stringify([fields, empty]));

    t.log.info('=== 6. the two pages the column no longer lists ===');
    const nav = PortalPages.kit.navPages().map(function (item) {
      return item.path;
    });
    t.check(PortalPages.find('/portal/tokens') === null &&
            PortalPages.find('/portal/openpgp') === null &&
            nav.indexOf('/portal/tokens') < 0 &&
            nav.indexOf('/portal/openpgp') < 0 &&
            nav.indexOf('/portal/mfa') >= 0 &&
            PortalRuntime.MOVED['/portal/tokens'] ===
              '/portal/tokens-and-keys#tk-hardware-tokens' &&
            PortalRuntime.MOVED['/portal/openpgp'] ===
              '/portal/tokens-and-keys#tk-openpgp',
            '6. Security keys and OpenPGP are not pages; a bookmark of ' +
            'either opens its tab, and Authenticator app stays',
            JSON.stringify({ nav: nav, moved: PortalRuntime.MOVED }));

    t.log.info('=== 7. OpenPGP and S/MIME ===');
    const OpenPgp = require('../portal/web_openpgp');
    const pem = '-----BEGIN CERTIFICATE-----\nQQ==\n' +
      '-----END CERTIFICATE-----\n';
    const og = OpenPgp.render({
      key: null, mail: 'erin@example.org',
      challenge: { text: 'CHALLENGE', expiresAt: '2026-11-30T00:00:00Z' },
      mailEncryption: { choice: 'smime', openpgpUsable: false,
        smimeUsable: true,
        smimeCertificate: { subject: 'CN=erin', serial: '0abc', pem: pem } },
      smimeKemChallenge: { algorithm: 'ML-KEM-768', cipherText: 'AAAA',
                           expiresAt: '2026-11-30T00:00:00Z' }
    }, { t: T });
    const kinds = {
      'openpgp-key': 'openpgp-public',
      'openpgp-signed': 'openpgp-signed',
      'openpgp-smime-cert': 'certificate',
      'openpgp-kem-key': 'public-key'
    };
    t.check(Object.keys(kinds).every(function (box) {
      return new RegExp('<div class="pem-row"><textarea id="' + box +
                        '"[^>]*></textarea><span class="pem-file">').test(og) &&
        new RegExp('data-pem-file="' + box + '" data-pem-kind="' +
                   kinds[box] + '"').test(og);
    }) && !/data-pem-file="openpgp-kem-secret"/.test(og) &&
            /id="openpgp-kem-secret" name="secret"/.test(og),
            '7. each box a person fills has a chooser; the secret does not');
    const chosen = og.match(/<input type="file"[^>]*>/g) || [];
    t.check(chosen.length >= 4 && chosen.every(function (one) {
      return !/\sname="/.test(one);
    }), '7. no chooser has a name', String(chosen.length));
    const chalAt = og.indexOf('id="openpgp-challenge"');
    const howAt = og.indexOf('portalOpenpgp.register.howTo');
    const gpgAt = og.indexOf('gpg --clearsign');
    const ctAt = og.indexOf('id="openpgp-kem-ciphertext"');
    const pkeyAt = og.indexOf('openssl pkeyutl');
    const genAt = og.indexOf('openssl genpkey');
    const kemHow = og.indexOf('portalOpenpgp.kem.howTo');
    t.check(chalAt >= 0 && howAt > chalAt && gpgAt > howAt &&
            ctAt >= 0 && pkeyAt > ctAt && genAt > kemHow &&
            !/<details[^>]* open/.test(og),
            '7. the gpg and openssl recipes fold away; the challenge and ' +
            'the ciphertext stay visible');
    t.check(/<table class="smimecerts" id="openpgp-smime">/.test(og) &&
            /data-cert-href="\/account-api\/openpgp\/certificate"/.test(og) &&
            /id="openpgp-smime-download" download="smime\.pem" href="data:application\/x-pem-file/
              .test(og) && og.indexOf('CN=erin') >= 0,
            '7. the S/MIME certificate is a row, a details link and a ' +
            'download');
    const noSmime = OpenPgp.render({ key: null, mailEncryption: {} },
                                   { t: T });
    t.check(/<p id="openpgp-smime">/.test(noSmime) &&
            noSmime.indexOf('smimecerts') < 0,
            '7. no S/MIME certificate stays a sentence');

    t.log.info('=== 8. paging ===');
    t.check(html.indexOf('pager-') < 0,
            '8. one page draws no pager');
    const manyTokens = [];
    const manyCerts = [];
    for (let i = 0; i < 21; i++) {
      manyTokens.push({ key: 'yubico/' + i, vendor: 'yubico',
        serial: String(i), model: 'YubiKey', status: 'active',
        credentials: [] });
      manyCerts.push({ serialHex: i.toString(16), keyType: 'ssh-ed25519',
        keyFingerprint: 'SHA256:x', principals: ['erin'],
        issuedAt: '2026-11-23T00:00:00Z',
        notAfter: '2026-11-23T00:05:00Z', hardwareBound: false,
        authority: 'classical', revoked: false, revokedAt: '' });
    }
    const paging = { page: 1, pages: 2, per: 20, total: 21 };
    const pagedView = Object.assign({}, view, {
      tokens: manyTokens.slice(0, 20),
      tokensPaging: paging,
      ssh: { certificates: manyCerts.slice(0, 20), paging: paging,
             lifetimes: view.ssh.lifetimes }
    });
    const paged = Page.render(pagedView, ctx);
    t.check(paged.indexOf('id="pager-tokensPage"') >= 0 &&
            paged.indexOf('href="/portal/tokens-and-keys?tokensPage=2' +
                          '#tk-hardware-tokens"') >= 0 &&
            paged.indexOf('id="pager-sshPage"') >= 0 &&
            paged.indexOf('href="/portal/tokens-and-keys?sshPage=2' +
                          '#tk-ssh"') >= 0,
            '8. each list moves on its own parameter and stays on its tab');
    const back = Page.render(Object.assign({}, pagedView, {
      tokensPaging: { page: 2, pages: 2, per: 20, total: 21 },
      ssh: Object.assign({}, pagedView.ssh, {
        paging: { page: 2, pages: 2, per: 20, total: 21 } })
    }), Object.assign({}, ctx, {
      query: { tokensPage: '2', sshPage: '2' } }));
    t.check(back.indexOf('href="/portal/tokens-and-keys?sshPage=2' +
                          '#tk-hardware-tokens"') >= 0 &&
            back.indexOf('href="/portal/tokens-and-keys?tokensPage=2' +
                          '#tk-ssh"') >= 0 &&
            back.indexOf('tokensPage=1') < 0 &&
            back.indexOf('sshPage=1') < 0,
            '8. page 1 omits its parameter and keeps the other list\'s');
    const { AccountTokens } = require('../portal/account_tokens');
    const { AccountSshUserCa } = require('../account-api/ssh_user_ca');
    const held = [];
    for (let n = 0; n < 21; n++) {
      held.push({ key: 'yubico/' + n, vendor: 'yubico', serial: String(n),
        model: 'YubiKey 5', formFactor: 'usb-a', attested: true,
        status: n === 0 ? 'lost' : 'active', lostAt: '',
        registeredAt: '', credentials: [] });
    }
    const deps = Object.assign({}, AccountTokens.defaultDeps(), {
      hardwareTokens: { tokensOf: async function () { return held; } },
      pivEnrolment: { escrowedOf: function () { return []; } },
      enrolledOf: function () { return []; },
      config: { value: function () { return false; } }
    });
    const api = new AccountTokens(deps);
    const first = await api.view({ username: 'erin' }, '');
    const last = await api.view({ username: 'erin' }, 50);
    const sshPage = AccountSshUserCa.pageOf(manyCerts, '2');
    t.check(first.tokens.length === 20 && first.tokens[0].key ===
            'yubico/0' && first.tokensPaging.page === 1 &&
            first.tokensPaging.pages === 2 && first.tokensPaging.per === 20 &&
            first.tokensPaging.total === 21 &&
            first.tokenChoices.length === 20 &&
            first.tokenChoices.every(function (one) {
              return one.key !== 'yubico/0' && !one.status;
            }) && last.tokensPaging.page === 2 && last.tokens.length === 1 &&
            last.tokens[0].key === 'yubico/20' &&
            sshPage.paging.page === 2 && sshPage.rows.length === 1 &&
            sshPage.rows[0].serialHex === '14',
            '8. a page past the end is the last, and the attach menu ' +
            'drops a lost token',
            JSON.stringify({ paging: first.tokensPaging,
                             choices: first.tokenChoices.length,
                             last: last.tokensPaging, ssh: sshPage.paging }));
    log.debug('Leaving run().');
  }
};
