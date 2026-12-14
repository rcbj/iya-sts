// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_pem_file.js
//
// ===========================================================================
// THE PORTAL'S PEM FILE CHOOSERS (#2294), IN PROCESS.
//
// `portal/web_pem_file.ts` runs in the browser: the PIV enrolment's three
// boxes take a chosen file only when it is the PEM the box takes. Here its
// check is held to real material made by this service's own encoder and by
// node, and to every way a file is wrong:
//
//   A. ACCEPTED: a certificate and a certificate request, each as the box
//      for it takes it; text around the block is not put in the box.
//   B. REFUSED BY ARMOUR: no block, a private key, a request in a
//      certificate box (and the reverse), two blocks, mismatched armour.
//   C. REFUSED BY CONTENT: base64 that is not base64, DER cut short, a
//      SEQUENCE that is not a certificate, a file over 64 KiB.
//   D. THE CHOOSER: a chosen file fills its box and says so; a wrong one
//      leaves the box as it was and says why; the form's markup draws all
//      three choosers with no name, so a file is never sent.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'portal_pem_file',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// A fake element: an attribute table, a value and a text.
function element(attributes) {
  log.debug("Entering element().");
  const listeners = {};
  log.debug("Leaving element().");
  return {
    value: '', textContent: '', className: '',
    getAttribute: function (name) {
      return Object.prototype.hasOwnProperty.call(attributes, name)
        ? attributes[name] : null;
    },
    addEventListener: function (type, fn) {
      listeners[type] = fn;
    },
    fire: function (type) {
      return listeners[type] && listeners[type]();
    }
  };
}

async function run(t) {
  log.debug("Entering run().");
  t.log.info('=== the portal\'s PEM file choosers (#2294) ===');
  const PemFile = require('../portal/web_pem_file');
  const keyMaterial = require('../common/crypto_impl/key_material');
  const x509 = require('../common/crypto_impl/x509');
  const testCa = require('./protocol/outbound_test_ca');

  const ca = await testCa.makeCa();
  const certPem = ca.certPem;
  const pair = await keyMaterial.generateKeyPair('ec-p256');
  const csr = await x509.certificationRequest({ subject: 'CN=alice',
    publicKeyPem: pair.publicPem, privateKeyPem: pair.privatePem,
    subjectAltName: [] });
  const csrPem = '-----BEGIN CERTIFICATE REQUEST-----\n' +
    Buffer.from(csr.der).toString('base64').replace(/(.{64})/g, '$1\n')
      .replace(/\n$/, '') + '\n-----END CERTIFICATE REQUEST-----\n';
  const keyPem = nodeCrypto.generateKeyPairSync('ec',
    { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8',
                                                 format: 'pem' });
  const why = function (text, kind) {
    log.debug("Entering why().");
    const out = PemFile.check(text, kind);
    log.debug("Leaving why().");
    return out.ok ? '' : out.why;
  };

  // A. Accepted.
  const cert = PemFile.check(certPem, 'certificate');
  t.check(cert.ok && cert.pem.indexOf('-----BEGIN CERTIFICATE-----') === 0,
          'A: a certificate is accepted in a certificate box', cert.why);
  const req = PemFile.check(csrPem, 'request');
  t.check(req.ok, 'A: a certificate request is accepted in a request box',
          req.why);
  const wrapped = PemFile.check('Certificate:\n    Data: ...\n' + certPem +
                                'trailing words\n', 'certificate');
  t.check(wrapped.ok && !/Data:|trailing/.test(wrapped.pem),
          'A: text around the block is not put in the box', wrapped.pem);
  t.check(Buffer.from(cert.pem.replace(/-----[^-]+-----|\s/g, ''),
                      'base64').equals(Buffer.from(certPem
                        .replace(/-----[^-]+-----|\s/g, ''), 'base64')),
          'A: the block put in the box is the file\'s bytes');

  // B. Refused by armour.
  t.check(/no PEM block/.test(why('hello', 'certificate')),
          'B: a file with no PEM block is refused');
  t.check(/PRIVATE KEY/.test(why(keyPem, 'certificate')),
          'B: a private key is refused, named by its label');
  t.check(why(csrPem, 'certificate') !== '',
          'B: a certificate request is refused in a certificate box');
  t.check(why(certPem, 'request') !== '',
          'B: a certificate is refused in a request box');
  t.check(/2 PEM blocks/.test(why(certPem + certPem, 'certificate')),
          'B: a file holding two certificates is refused');
  t.check(/ends with/.test(why(certPem.replace('END CERTIFICATE',
                                               'END X509 CRL'),
                               'certificate')),
          'B: a block whose END line names another label is refused');

  // C. Refused by content.
  t.check(/base64/.test(why('-----BEGIN CERTIFICATE-----\nnot*base64!\n' +
                            '-----END CERTIFICATE-----\n', 'certificate')),
          'C: base64 that is not base64 is refused');
  const der = Buffer.from(certPem.replace(/-----[^-]+-----|\s/g, ''),
                          'base64');
  const cut = PemFile.pem('CERTIFICATE',
                          der.subarray(0, der.length - 8).toString('base64'));
  t.check(why(cut, 'certificate') !== '', 'C: DER cut short is refused');
  const notCert = PemFile.pem('CERTIFICATE',
    Buffer.from([0x30, 0x03, 0x02, 0x01, 0x05]).toString('base64'));
  t.check(why(notCert, 'certificate') !== '',
          'C: a SEQUENCE that is not a certificate is refused');
  t.check(/64 KiB/.test(why(certPem + ' '.repeat(70000), 'certificate')),
          'C: a file over 64 KiB is refused');
  t.check(why(PemFile.pem('CERTIFICATE REQUEST', der.toString('base64')),
              'request') !== '',
          'C: a certificate\'s DER labelled as a request is refused');

  // D. The chooser.
  const t9 = { text: function (key, values) {
    return key + ' ' + JSON.stringify(values || {});
  } };
  const box = element({});
  box.value = 'what was there';
  const note = element({});
  const make = function (text, name) {
    log.debug("Entering make().");
    const input = element({ 'data-pem-file': 'box', 'data-pem-note': 'note',
                            'data-pem-kind': 'certificate' });
    input.files = [{ name: name, size: text.length,
                     text: function () {
                       return Promise.resolve(text);
                     } }];
    log.debug("Leaving make().");
    return input;
  };
  const doc = {
    getElementById: function (id) {
      return id === 'box' ? box : (id === 'note' ? note : null);
    },
    querySelectorAll: function () {
      return [];
    }
  };
  await PemFile.read(doc, make(keyPem, 'key.pem'), t9);
  t.check(box.value === 'what was there' &&
          /fileRefused/.test(note.textContent) &&
          /key\.pem/.test(note.textContent),
          'D: a wrong file leaves the box as it was and says why',
          note.textContent);
  await PemFile.read(doc, make(certPem, 'f9.pem'), t9);
  t.check(box.value === cert.pem && /fileRead/.test(note.textContent),
          'D: a certificate file fills its box and says so',
          note.textContent);

  const pages = require('../portal/web_tokens');
  const html = pages.enrolCard({ piv: { profiles: ['piv-auth'] } },
    { html: function (key) {
      return key;
    }, text: function (key) {
      return key;
    } });
  const choosers = html.match(/<input type="file"[^>]*>/g) || [];
  t.check(choosers.length === 3, 'D: the PIV form draws three file choosers',
          String(choosers.length));
  t.check(choosers.every(function (one) {
    return !/\sname="/.test(one);
  }), 'D: no chooser has a name, so the form never sends a file');
  t.check(/data-pem-file="piv-csr" data-pem-kind="request"/.test(html) &&
          /data-pem-file="piv-attest" data-pem-kind="certificate"/
            .test(html) &&
          /data-pem-file="piv-f9" data-pem-kind="certificate"/.test(html),
          'D: each chooser names its box and the kind it checks');

  // E. The issued certificate's download (#2296).
  const issuedHtml = pages.enrolCard({ piv: { profiles: ['piv-auth'] },
    issued: { profile: 'piv-auth', certificatePem: certPem } },
  { html: function (key) {
    return key;
  }, text: function (key) {
    return key;
  } });
  const link = /<a class="btn" id="piv-issued-download" download="cert\.pem" href="data:application\/x-pem-file;charset=utf-8,([^"]*)">portalTokens\.piv\.save<\/a>/
    .exec(issuedHtml);
  t.check(!!link, 'E: the new certificate has a download link named ' +
          'cert.pem beside its box', issuedHtml.slice(0, 400));
  t.check(!!link && decodeURIComponent(link[1].replace(/&amp;/g, '&')) ===
          certPem, 'E: the download is exactly the certificate in the box');

  // F. The PIV tab's layout and certificates (#2299).
  const tr = { html: function (key) {
    return key;
  }, text: function (key) {
    return key;
  }, date: function (value) {
    return 'D(' + value + ')';
  } };
  const form = pages.enrolCard({ piv: { profiles: ['piv-auth'] } }, tr);
  t.check(['piv-csr', 'piv-attest', 'piv-f9'].every(function (box) {
    return new RegExp('<div class="pem-row"><textarea id="' + box +
                      '"[^>]*></textarea><span class="pem-file">')
      .test(form);
  }), 'F: each PEM box and its file chooser are on one row');
  const certs = pages.certificatesCard({
    issued: { serialHex: 'bb' },
    pivCertificates: [
      { serialHex: 'bb', profile: 'piv-auth', subject: 'CN=alice',
        keyAlg: 'ec-p256', notAfter: '2027-01-01T00:00:00Z',
        issuedAt: '2026-11-27T00:00:00Z', status: 'valid' },
      { serialHex: 'aa', profile: 'piv-sign', subject: 'CN=<b>x</b>',
        keyAlg: '', notAfter: '2027-01-01T00:00:00Z',
        issuedAt: '2026-11-26T00:00:00Z', status: 'revoked' }] }, tr);
  t.check(/<tr class="fresh-row"><td class="slot">9a<\/td><td>piv-auth \(ec-p256\)/
            .test(certs), 'F: the certificate just issued is the ' +
          'highlighted row, with its slot and key', certs.slice(0, 400));
  t.check(/<td class="slot">9c<\/td>/.test(certs) &&
          /class="state-revoked">portalTokens\.piv\.certs\.revoked/
            .test(certs), 'F: each row shows its slot and its state, ' +
          'coloured as the Certificates page colours it');
  t.check(/<td><a href="#tk-piv" class="piv-cert-open" data-piv-cert="bb">CN=alice<\/a><\/td><td class="serial">/
            .test(certs), 'F: the subject opens the certificate details ' +
          'dialog, by serial');
  t.check(/<table class="pivcerts"><tr><th class="slot">/.test(certs) &&
          /<th class="serial">/.test(certs),
          'F: the slot column is narrow and the serial column wide');
  t.check(certs.indexOf('<b>x</b>') < 0 &&
          certs.indexOf('&lt;b&gt;x&lt;/b&gt;') >= 0,
          'F: a subject is escaped');
  t.check(/id="piv-certificates-none"/.test(pages.certificatesCard(
    { pivCertificates: [] }, tr)), 'F: no certificate says so');
  const tk = require('../portal/web_tokens_and_keys');
  const tabbed = tk.render({ piv: { profiles: ['piv-auth'] },
    pivCertificates: [] }, { t: tr, me: {} });
  t.check(/id="tk-piv">[\s\S]*id="piv-enrol"[\s\S]*id="piv-certificates"/
            .test(tabbed), 'F: the PIV tab draws the certificates after ' +
          'the enrolment form');

  // G. The details door (#2302): a held serial is described, anything else
  // is a 404, and only the caller's own entry is read.
  const { AccountTokens } = require('../portal/account_tokens');
  const deps = Object.assign({}, AccountTokens.defaultDeps());
  const asked = [];
  deps.enrolledOf = function (username) {
    asked.push(username);
    return [{ serialHex: '0abc', profile: 'piv-auth',
              certificatePem: 'PEM-OF-0ABC' },
            { serialHex: '0def', profile: 'tls-client',
              certificatePem: 'PEM-OF-0DEF' }];
  };
  const described = [];
  deps.ownDetailsView = function (pem) {
    described.push(pem);
    return Promise.resolve({ ok: true, realm: 'default', appearances: [] });
  };
  const sent = [];
  const ctx = {
    json: function (res, status, body) {
      sent.push({ status: status, body: body });
      return body;
    },
    refuse: function (res, status, code, sentence) {
      sent.push({ status: status, code: code, sentence: sentence });
      return null;
    }
  };
  const tokens = new AccountTokens(deps);
  await tokens.certificateDetails(ctx, {}, { username: 'alice' }, '0A:BC');
  t.check(sent[0] && sent[0].status === HttpStatus.OK &&
          described[0] === 'PEM-OF-0ABC' && asked[0] === 'alice',
          'G: a PIV certificate on the caller\'s own entry is described, ' +
          'its serial read with colons and any case', JSON.stringify(sent[0]));
  await tokens.certificateDetails(ctx, {}, { username: 'alice' }, '0def');
  t.check(sent[1] && sent[1].status === HttpStatus.NOT_FOUND &&
          sent[1].code === 'STS-ACCOUNT-0026' && described.length === 1,
          'G: a certificate that is not a PIV one is not described',
          JSON.stringify(sent[1]));
  await tokens.certificateDetails(ctx, {}, { username: 'alice' }, 'ffff');
  t.check(sent[2] && sent[2].status === HttpStatus.NOT_FOUND && described
    .length === 1,
          'G: a serial the caller does not hold is a 404');

  // H. The how-to folds away (#2302).
  const folded = pages.enrolCard({ piv: { profiles: ['piv-auth'] } }, tr);
  t.check(/<details class="piv-howto"><summary>portalTokens\.piv\.howTo<\/summary><p class="sub">portalTokens\.piv\.intro<\/p><pre>portalTokens\.piv\.commands<\/pre><p class="note">portalTokens\.piv\.commandsCase<\/p><\/details>/
            .test(folded) && !/<details[^>]* open/.test(folded),
          'H: the intro, the ykman commands and the case note fold into ' +
          'one section, shut by default');
  const en = JSON.parse(require('fs').readFileSync(require('path').join(
    __dirname, '..', 'common', 'locales', 'portalTokens', 'en.json'),
    'utf8'));
  t.check(/--algorithm eccp256 --pin-policy once --touch-policy always/
            .test(en['piv.commands']),
          'H: the commands write their option values in lower case');

  // I. The dialog reads the details view, not the account API envelope.
  // apiJson answers `{ status, json }`. That envelope has no `ok`, and the
  // dialog then says "Certificate not available" for every certificate.
  const PivCertificateDialog = require('../portal/web_piv_certificate');
  const describedView = { ok: true, realm: 'default',
                          certificate: { summary: { subject: 'CN=alice' } } };
  t.check(PivCertificateDialog.viewOf({ status: HttpStatus.OK, json:
                                      describedView,
                                        res: {} }) === describedView,
          'I: the account API envelope is unwrapped to the details view');
  t.check(PivCertificateDialog.viewOf(describedView) === describedView,
          'I: a bare details view is left as it is');
  const refused = PivCertificateDialog.viewOf({ status: HttpStatus.NOT_FOUND,
    json: { ok: false, errors: ['No PIV certificate on your entry.'] } });
  t.check(refused.ok === false &&
          refused.errors[0] === 'No PIV certificate on your entry.',
          'I: a refusal keeps the API\'s sentence');
  const missing = PivCertificateDialog.viewOf(null);
  t.check(missing.ok === false &&
          /could not be opened/.test(missing.errors[0]),
          'I: no answer is the dialog\'s refusal');

  // J. SSH, OpenPGP and an ML-KEM public key. An OpenSSH box is given one
  // authorized-key line. An OpenPGP block is put back as the file wrote it.
  const ed = nodeCrypto.generateKeyPairSync('ed25519');
  const edPem = ed.publicKey.export({ type: 'spki', format: 'pem' });
  const edAsKey = PemFile.check(edPem, 'public-key');
  t.check(edAsKey.ok &&
          edAsKey.pem.indexOf('-----BEGIN PUBLIC KEY-----') === 0,
          'J: an Ed25519 subject public key is re-armoured', edAsKey.why);
  const edLine = PemFile.check(edPem, 'openssh-public');
  const edRaw = Buffer.from(edPem.replace(/-----[^-]+-----|\s/g, ''),
                            'base64').subarray(-32);
  const edBlob = edLine.ok
    ? Buffer.from(edLine.pem.split(' ')[1], 'base64') : Buffer.alloc(0);
  t.check(edLine.ok && edLine.pem.indexOf('ssh-ed25519 ') === 0 &&
          edLine.pem.indexOf('\n') < 0 &&
          edBlob.subarray(-32).equals(edRaw),
          'J: the same key is one ssh-ed25519 line carrying its 32 bytes',
          edLine.pem);
  const raw = Buffer.alloc(32, 7);
  const blob = Buffer.concat([
    Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'),
    Buffer.from([0, 0, 0, 32]), raw
  ]);
  const b64 = blob.toString('base64');
  const armour = b64.match(/.{1,64}/g).join('\n') + '\n';
  const fromLine = PemFile.check('ssh-ed25519 ' + b64 + ' a comment',
                                  'openssh-public');
  t.check(fromLine.ok && fromLine.pem === 'ssh-ed25519 ' + b64,
          'J: an authorized-key line drops its comment', fromLine.pem);
  const fromOpenssh = PemFile.check(
    '-----BEGIN OPENSSH PUBLIC KEY-----\n' + armour +
    '-----END OPENSSH PUBLIC KEY-----\n', 'openssh-public');
  t.check(fromOpenssh.ok && fromOpenssh.pem === 'ssh-ed25519 ' + b64,
          'J: an OpenSSH public-key PEM becomes that line', fromOpenssh.pem);
  const fromSsh2 = PemFile.check(
    '---- BEGIN SSH2 PUBLIC KEY ----\nComment: hi\n' + armour +
    '---- END SSH2 PUBLIC KEY ----\n', 'openssh-public');
  t.check(fromSsh2.ok && fromSsh2.pem === 'ssh-ed25519 ' + b64,
          'J: an RFC 4716 public key becomes that line', fromSsh2.why);
  const rsa = nodeCrypto.generateKeyPairSync('rsa',
                                              { modulusLength: 2048 });
  const pkcs1 = rsa.publicKey.export({ type: 'pkcs1', format: 'pem' });
  const rsaSpki = rsa.publicKey.export({ type: 'spki', format: 'pem' });
  const fromPkcs1 = PemFile.check(pkcs1, 'openssh-public');
  const fromRsaSpki = PemFile.check(rsaSpki, 'openssh-public');
  const jwk = rsa.publicKey.export({ format: 'jwk' });
  const rsaBody = fromPkcs1.ok
    ? Buffer.from(fromPkcs1.pem.split(' ')[1], 'base64') : Buffer.alloc(0);
  const rsaFields = [];
  for (let at = 0; at + 4 <= rsaBody.length;) {
    const n = rsaBody.readUInt32BE(at);
    at += 4;
    rsaFields.push(rsaBody.subarray(at, at + n));
    at += n;
  }
  const magnitude = function (buf) {
    log.debug("Entering magnitude().");
    let i = 0;
    while (i < buf.length - 1 && buf[i] === 0) {
      i += 1;
    }
    const out = buf.subarray(i).toString('base64').replace(/=+$/, '')
      .replace(/\+/g, '-').replace(/\//g, '_');
    log.debug("Leaving magnitude().");
    return out;
  };
  t.check(fromPkcs1.ok && fromRsaSpki.ok &&
          fromPkcs1.pem === fromRsaSpki.pem &&
          rsaFields[0] && rsaFields[0].toString() === 'ssh-rsa' &&
          magnitude(rsaFields[1]) === jwk.e &&
          magnitude(rsaFields[2]) === jwk.n,
          'J: PKCS#1 and SPKI RSA become the same ssh-rsa line',
          fromPkcs1.why + ' / ' + fromRsaSpki.why);
  const ec = nodeCrypto.generateKeyPairSync('ec',
                                             { namedCurve: 'prime256v1' });
  const ecLine = PemFile.check(ec.publicKey.export({ type: 'spki',
                                                     format: 'pem' }),
                               'openssh-public');
  t.check(ecLine.ok && ecLine.pem.indexOf('ecdsa-sha2-nistp256 ') === 0,
          'J: a P-256 subject public key is ecdsa-sha2-nistp256',
          ecLine.why || ecLine.pem.slice(0, 48));
  t.check(/private key/.test(why(keyPem, 'openssh-public')),
          'J: a private key is refused in the SSH box');
  t.check(/2 keys/.test(why('ssh-ed25519 ' + b64 + '\nssh-ed25519 ' + b64,
                            'openssh-public')),
          'J: two OpenSSH keys are refused');
  t.check(/base64/.test(why('ssh-ed25519 not!base64', 'openssh-public')),
          'J: an authorized-key line with bad base64 is refused');
  t.check(/certificate/.test(why(
    'ssh-ed25519-cert-v01@openssh.com ' + b64, 'openssh-public')),
          'J: an SSH certificate is refused in the public-key box');
  t.check(why(certPem, 'public-key') !== '',
          'J: a certificate is refused in a subject-public-key box');
  const armor = Buffer.from('hello openpgp key').toString('base64');
  const pgp = '-----BEGIN PGP PUBLIC KEY BLOCK-----\n' +
    'Version: GnuPG v2\n\n' + armor + '\n=abcd\n' +
    '-----END PGP PUBLIC KEY BLOCK-----\n';
  const pgpOk = PemFile.check(pgp, 'openpgp-public');
  t.check(pgpOk.ok && pgpOk.pem.indexOf('Version: GnuPG v2') >= 0 &&
          pgpOk.pem.indexOf('=abcd') >= 0 && pgpOk.pem.indexOf(armor) >= 0,
          'J: an OpenPGP public key keeps its header and checksum',
          pgpOk.why);
  const clearsign = '-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n' +
    'hello: world\n-----BEGIN PGP SIGNATURE-----\n\n' + armor +
    '\n=abcd\n-----END PGP SIGNATURE-----\n';
  const signedOk = PemFile.check(clearsign, 'openpgp-signed');
  t.check(signedOk.ok && signedOk.pem.indexOf('hello: world') >= 0,
          'J: a clearsign is accepted whole', signedOk.why);
  t.check(why(clearsign, 'openpgp-public') !== '',
          'J: a clearsign is refused in the public-key box');
  t.check(/private key/.test(why(
    '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n' + armor +
    '\n-----END PGP PRIVATE KEY BLOCK-----\n', 'openpgp-public')),
          'J: an OpenPGP private key is refused');
  box.value = '';
  note.textContent = '';
  const sshInput = element({ 'data-pem-file': 'box',
                             'data-pem-note': 'note',
                             'data-pem-kind': 'openssh-public' });
  sshInput.files = [{ name: 'id.pub', size: edPem.length,
                      text: function () {
                        return Promise.resolve(edPem);
                      } }];
  await PemFile.read(doc, sshInput, t9);
  t.check(box.value.indexOf('ssh-ed25519 ') === 0 &&
          /portalTokens\.file\.read/.test(note.textContent) &&
          !/fileRead/.test(note.textContent),
          'J: an OpenSSH file says it was put in the box',
          note.textContent);

  // The S/MIME details door: the caller's certificate, or a 404 when the
  // entry has none that can receive now.
  const { AccountOpenPgp } = require('../portal/account_openpgp');
  const pgpSent = [];
  const pgpCtx = {
    BASE: '/account-api',
    json: function (res, status, body) {
      pgpSent.push({ status: status, body: body });
      return body;
    },
    refuse: function (res, status, code, sentence) {
      pgpSent.push({ status: status, code: code, sentence: sentence });
      return null;
    }
  };
  const pgpDeps = {
    log: log,
    openpgpKeys: { smimePemOf: function () {
      return '-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n';
    } },
    ownDetailsView: function (pem) {
      return Promise.resolve({ ok: true, pem: pem });
    }
  };
  const accountPgp = new AccountOpenPgp(pgpDeps);
  await accountPgp.certificateDetails(pgpCtx, {}, { username: 'erin' });
  t.check(pgpSent[0] && pgpSent[0].status === HttpStatus.OK && pgpSent[0].body
    .ok &&
          /BEGIN CERTIFICATE/.test(pgpSent[0].body.pem),
          'J: the caller\'s S/MIME certificate is described',
          JSON.stringify(pgpSent[0]));
  pgpDeps.openpgpKeys.smimePemOf = function () {
    return '';
  };
  await accountPgp.certificateDetails(pgpCtx, {}, { username: 'erin' });
  t.check(pgpSent[1] && pgpSent[1].status === HttpStatus.NOT_FOUND &&
          pgpSent[1].code === 'STS-ACCOUNT-0027',
          'J: no S/MIME certificate is a 404', JSON.stringify(pgpSent[1]));
  pgpDeps.openpgpKeys.smimePemOf = function () {
    return 'PEM';
  };
  pgpDeps.ownDetailsView = function () {
    return Promise.resolve({ ok: false });
  };
  await accountPgp.certificateDetails(pgpCtx, {}, { username: 'erin' });
  t.check(pgpSent[2] &&
          pgpSent[2].status === HttpStatus.INTERNAL_SERVER_ERROR &&
          pgpSent[2].code === 'STS-ACCOUNT-0025',
          'J: a certificate that cannot be described is a 500',
          JSON.stringify(pgpSent[2]));
  pgpDeps.openpgpKeys.smimePemOf = function () {
    throw new Error('directory down');
  };
  await accountPgp.certificateDetails(pgpCtx, {}, { username: 'erin' });
  t.check(pgpSent[3] &&
          pgpSent[3].status === HttpStatus.INTERNAL_SERVER_ERROR &&
          pgpSent[3].code === 'STS-ACCOUNT-0025',
          'J: a directory read that throws is a 500',
          JSON.stringify(pgpSent[3]));
  const ops = accountPgp.accountOperations(pgpCtx);
  t.check(ops.some(function (op) {
    return op.method === 'GET' && op.access === 'person' &&
      op.operationId === 'getSmimeCertificate' &&
      op.path === '/account-api/openpgp/certificate';
  }), 'J: the details door is a person-scoped GET');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'portal_pem_file',
  describe: 'The portal\'s PIV PEM file choosers take a file only when it is ' +
            'the certificate or request its box takes, checked in the ' +
            'browser by armour, base64 and DER shape',
  run: run
};
