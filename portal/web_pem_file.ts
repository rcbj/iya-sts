// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_pem_file.ts
//
// ===========================================================================
// A PEM FILE CHOSEN FOR A TEXT BOX, READ AND CHECKED IN THE BROWSER (#2294).
//
// The portal's PIV enrolment (`web_tokens.ts`) takes three PEM texts: the
// certificate request and the two attestation certificates `ykman` writes.
// The SSH and OpenPGP tabs use the same chooser for the boxes a person
// fills. Each box gains a file chooser. The file is read in the browser,
// never uploaded as a file, and put in the box only when it is what the
// box takes:
//
//   * PEM armour, with exactly one block of the label the box takes
//     (`CERTIFICATE`, or `CERTIFICATE REQUEST` / `NEW CERTIFICATE REQUEST`);
//   * base64 holding nothing but the base64 alphabet, padded where needed;
//   * DER that is the structure that label names: a Certificate's
//     SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } with
//     the tbsCertificate's serial, issuer, validity, subject and key
//     (RFC 5280 section 4.1), or a CertificationRequest's SEQUENCE {
//     certificationRequestInfo, signatureAlgorithm, signature } with its
//     version 0, subject, key and attributes (RFC 2986 section 4). Every
//     length is read and must end exactly where its parent does.
//
// What goes in the box is the block alone, re-wrapped at 64 columns, so
// text around it in the file (`openssl -text` output, a bag attribute) is
// not sent. An OpenSSH public key is not PEM: the box is given one
// authorized-key line (`ssh-ed25519 AAAA...`), converted from an OpenSSH
// or SSH2 or subject-public-key PEM when the file is one of those, and a
// private key is refused. An OpenPGP public key and a clearsigned message
// are put back as the armour the file held, checksum included, because
// re-wrapping would change what GnuPG checks. An ML-KEM public key is a
// subject public key (RFC 5280 section 4.1), not a certificate. This is a
// check of SHAPE, made so a wrong file is named at once: the signature,
// the key and what the certificate says are the server's questions, and
// it asks them whatever the box holds (`cert_enrollment.ts`,
// `piv_attestation.ts`, `ssh_user_ca.ts`). A static utility class
// requiring nothing, so the portal's bundle carries it.
// ===========================================================================

type Json = any;

/** What a check found. */
interface PemCheck {
  ok: boolean;
  pem: string;
  why: string;
}

/** One DER element: its tag, where its value starts and ends. */
interface DerElement {
  tag: number;
  start: number;
  end: number;
}

class PemFile {
  /** The largest file read, in bytes: a certificate is a few kilobytes. */
  static readonly MAX_BYTES = 64 * 1024;

  /** The labels each kind of box takes. */
  static readonly LABELS: { [kind: string]: string[] } = {
    certificate: ['CERTIFICATE'],
    certificates: ['CERTIFICATE'],
    request: ['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST']
  };

  /**
   * Checks a file's text as the PEM a box of `kind` takes.
   *
   * @param text - the file's text
   * @param kind - `certificate`, `certificates`, `request`,
   *   `openssh-public`, `openpgp-public`, `openpgp-signed` or `public-key`
   * @returns the block to put in the box, or why it is refused
   */
  static check(text: string, kind: string): PemCheck {
    const body = String(text || '');
    if (body.length > PemFile.MAX_BYTES) {
      return PemFile.refused('the file is larger than 64 KiB');
    }
    // These are not one X.509 PEM block. A clearsigned message's BEGIN
    // line has no matching END (the END names the signature), so it has
    // to be taken before the generic parser.
    if (kind === 'openssh-public') {
      return PemFile.opensshPublic(body);
    }
    if (kind === 'openpgp-public') {
      return PemFile.openpgpPublic(body);
    }
    if (kind === 'openpgp-signed') {
      return PemFile.openpgpSigned(body);
    }
    if (kind === 'public-key') {
      return PemFile.subjectPublicKey(body);
    }
    const labels = PemFile.LABELS[kind] || [];
    const blocks: { label: string; base64: string }[] = [];
    const pattern = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----/g;
    let found = pattern.exec(body);
    while (found) {
      if (found[1] !== found[3]) {
        return PemFile.refused('a BEGIN ' + found[1] + ' line ends with ' +
                               'END ' + found[3]);
      }
      blocks.push({ label: found[1], base64: found[2] });
      found = pattern.exec(body);
    }
    if (!blocks.length) {
      return PemFile.refused('it holds no PEM block (-----BEGIN ' +
                             labels[0] + '-----)');
    }
    const wanted = blocks.filter(function (one) {
      return labels.indexOf(one.label) >= 0;
    });
    if (!wanted.length) {
      return PemFile.refused('it holds ' + blocks.map(function (one) {
        return one.label;
      }).join(', ') + ', not ' + labels[0]);
    }
    if (kind === 'certificates') {
      return PemFile.everyCertificate(wanted);
    }
    if (blocks.length > 1) {
      return PemFile.refused('it holds ' + blocks.length + ' PEM blocks; ' +
                             'choose a file holding one ' + labels[0]);
    }
    const der = PemFile.base64Bytes(wanted[0].base64);
    if (!der) {
      return PemFile.refused('its base64 is not valid');
    }
    const problem = kind === 'request' ? PemFile.requestProblem(der)
                                       : PemFile.certificateProblem(der);
    if (problem) {
      return PemFile.refused(problem);
    }
    return { ok: true, why: '',
             pem: PemFile.pem(wanted[0].label, wanted[0].base64) };
  }

  /**
   * A file of several certificates (#3148): each is checked, and every one
   * goes in the box.
   *
   * @param blocks - the certificate blocks
   * @returns the blocks to put in the box, or why one is refused
   */
  static everyCertificate(blocks: { label: string;
                                    base64: string }[]): PemCheck {
    for (const one of blocks) {
      const der = PemFile.base64Bytes(one.base64);
      const problem = der ? PemFile.certificateProblem(der)
                          : 'its base64 is not valid';
      if (problem) {
        return PemFile.refused(problem);
      }
    }
    return { ok: true, why: '', pem: blocks.map(function (one) {
      return PemFile.pem(one.label, one.base64).trim();
    }).join('\n') + '\n' };
  }

  /**
   * A refusal.
   *
   * @param why - the reason, in English
   * @returns the check's answer
   */
  static refused(why: string): PemCheck {
    return { ok: false, pem: '', why: why };
  }

  /**
   * The bytes base64 text holds, or null where it is not base64.
   *
   * @param text - the text between the armour lines
   * @returns the bytes, or null
   */
  static base64Bytes(text: string): Uint8Array | null {
    const compact = String(text).replace(/[\r\n\t ]/g, '');
    if (!compact || compact.length % 4 !== 0 ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
      return null;
    }
    let binary = '';
    try {
      binary = atob(compact);
    } catch {
      return null;
    }
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  /**
   * The block re-armoured at 64 columns.
   *
   * @param label - the block's label
   * @param base64 - its base64
   * @returns the PEM
   */
  static pem(label: string, base64: string): string {
    const compact = String(base64).replace(/[\r\n\t ]/g, '');
    const lines = compact.match(/.{1,64}/g) || [];
    return '-----BEGIN ' + label + '-----\n' + lines.join('\n') +
      '\n-----END ' + label + '-----\n';
  }

  /**
   * Base64 with the padding a decoder requires. OpenSSH often omits it.
   *
   * @param text - the compact or wrapped base64
   * @returns the padded text
   */
  static paddedBase64(text: string): string {
    const compact = String(text).replace(/[\r\n\t ]/g, '');
    const rest = compact.length % 4;
    return compact + (rest === 0 ? '' : '='.repeat(4 - rest));
  }

  /**
   * The bytes of a buffer, as base64.
   *
   * @param bytes - the bytes
   * @returns the base64
   */
  static base64Of(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  /**
   * An SSH length-prefixed string.
   *
   * @param text - the text, ASCII
   * @returns the encoding
   */
  static sshBytes(text: string): Uint8Array {
    const out = new Uint8Array(4 + text.length);
    const n = text.length;
    out[0] = (n >>> 24) & 255;
    out[1] = (n >>> 16) & 255;
    out[2] = (n >>> 8) & 255;
    out[3] = n & 255;
    for (let i = 0; i < n; i++) {
      out[4 + i] = text.charCodeAt(i);
    }
    return out;
  }

  /**
   * An SSH length-prefixed byte string, as a key's raw material is.
   *
   * @param bytes - the bytes
   * @returns the encoding
   */
  static sshRaw(bytes: Uint8Array): Uint8Array {
    const out = new Uint8Array(4 + bytes.length);
    const n = bytes.length;
    out[0] = (n >>> 24) & 255;
    out[1] = (n >>> 16) & 255;
    out[2] = (n >>> 8) & 255;
    out[3] = n & 255;
    out.set(bytes, 4);
    return out;
  }

  /**
   * An SSH mpint: a signed integer, a leading zero where the high bit is set.
   *
   * @param bytes - the DER INTEGER's contents
   * @returns the encoding
   */
  static mpint(bytes: Uint8Array): Uint8Array {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) {
      start += 1;
    }
    const high = (bytes[start] & 0x80) !== 0;
    const body = bytes.subarray(start);
    const n = body.length + (high ? 1 : 0);
    const out = new Uint8Array(4 + n);
    out[0] = (n >>> 24) & 255;
    out[1] = (n >>> 16) & 255;
    out[2] = (n >>> 8) & 255;
    out[3] = n & 255;
    if (high) {
      out[4] = 0;
    }
    out.set(body, high ? 5 : 4);
    return out;
  }

  /**
   * Several buffers, one after another.
   *
   * @param parts - the buffers
   * @returns one buffer
   */
  static concat(parts: Uint8Array[]): Uint8Array {
    let n = 0;
    for (let i = 0; i < parts.length; i++) {
      n += parts[i].length;
    }
    const out = new Uint8Array(n);
    let at = 0;
    for (let i = 0; i < parts.length; i++) {
      out.set(parts[i], at);
      at += parts[i].length;
    }
    return out;
  }

  /**
   * The first SSH string in a key blob.
   *
   * @param bytes - the blob
   * @param at - where it starts
   * @returns the text and where the next field starts, or null
   */
  static sshString(bytes: Uint8Array, at: number):
      { text: string; next: number } | null {
    if (at + 4 > bytes.length) {
      return null;
    }
    const n = ((bytes[at] * 256 + bytes[at + 1]) * 256 + bytes[at + 2]) *
      256 + bytes[at + 3];
    if (n < 1 || at + 4 + n > bytes.length) {
      return null;
    }
    let text = '';
    for (let i = 0; i < n; i++) {
      const c = bytes[at + 4 + i];
      if (c < 32 || c > 126) {
        return null;
      }
      text += String.fromCharCode(c);
    }
    return { text: text, next: at + 4 + n };
  }

  /**
   * Whether an OID element is exactly `bytes`.
   *
   * @param der - the bytes
   * @param el - the element
   * @param bytes - the OID's contents
   * @returns whether it is
   */
  static oidIs(der: Uint8Array, el: DerElement, bytes: number[]): boolean {
    if (el.tag !== 0x06 || el.end - el.start !== bytes.length) {
      return false;
    }
    for (let i = 0; i < bytes.length; i++) {
      if (der[el.start + i] !== bytes[i]) {
        return false;
      }
    }
    return true;
  }

  /**
   * One OpenSSH authorized-key line, the comment dropped.
   *
   * @param text - the file
   * @returns the line, or why it is refused
   */
  static opensshLine(text: string): PemCheck {
    const lines = String(text).split(/\r?\n/).map(function (one) {
      return one.trim();
    }).filter(function (one) {
      return !!one && one.charAt(0) !== '#';
    });
    if (lines.length !== 1) {
      return PemFile.refused(lines.length
        ? 'it holds ' + lines.length + ' keys; choose a file holding one'
        : 'it holds no OpenSSH public key');
    }
    const fields = lines[0].split(/\s+/);
    let type = '';
    let blob = '';
    for (let i = 0; i < fields.length - 1; i++) {
      if (/^(ssh-|ecdsa-|sk-)/.test(fields[i]) ||
          fields[i].indexOf('@openssh.com') >= 0) {
        type = fields[i];
        blob = fields[i + 1];
        break;
      }
    }
    if (!type) {
      return PemFile.refused('it is not an OpenSSH public key line');
    }
    if (type.indexOf('-cert-') >= 0) {
      return PemFile.refused('it is an SSH certificate, not a public key');
    }
    const der = PemFile.base64Bytes(PemFile.paddedBase64(blob));
    if (!der) {
      return PemFile.refused('its base64 is not valid');
    }
    const named = PemFile.sshString(der, 0);
    if (!named || named.text !== type) {
      return PemFile.refused('its key does not start with ' + type);
    }
    return { ok: true, why: '', pem: type + ' ' + PemFile.base64Of(der) };
  }

  /**
   * An OpenSSH public key file: one authorized-key line, or a PEM this
   * service can turn into one. The box is given the line, never the PEM,
   * because the issuer takes one line and refuses a newline.
   *
   * @param body - the file's text
   * @returns the line, or why it is refused
   */
  static opensshPublic(body: string): PemCheck {
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(body)) {
      return PemFile.refused('it holds a private key');
    }
    const ssh2 = body.split('---- BEGIN SSH2 PUBLIC KEY ----').length - 1;
    if (ssh2 > 1) {
      return PemFile.refused('it holds ' + ssh2 +
                             ' keys; choose a file holding one');
    }
    if (ssh2 === 1) {
      const wrapped =
        /---- BEGIN SSH2 PUBLIC KEY ----\r?\n([\s\S]*?)\r?\n---- END SSH2 PUBLIC KEY ----/
          .exec(body);
      if (!wrapped) {
        return PemFile.refused('a BEGIN SSH2 PUBLIC KEY line has no END');
      }
      const b64 = wrapped[1].split(/\r?\n/).filter(function (one) {
        return one.trim() && !/^[A-Za-z0-9-]+:/.test(one.trim());
      }).join('');
      const der = PemFile.base64Bytes(PemFile.paddedBase64(b64));
      return der ? PemFile.opensshBlob(der)
                 : PemFile.refused('its base64 is not valid');
    }
    const blocks = PemFile.armourBlocks(body);
    if (typeof blocks === 'string') {
      return PemFile.refused(blocks);
    }
    if (blocks.length > 1) {
      return PemFile.refused('it holds ' + blocks.length +
                             ' PEM blocks; choose a file holding one key');
    }
    if (blocks.length === 1) {
      return PemFile.opensshFromPem(blocks[0]);
    }
    return PemFile.opensshLine(body);
  }

  /**
   * The PEM blocks in a file, or why a BEGIN and its END disagree.
   *
   * @param body - the file's text
   * @returns the blocks, or a reason
   */
  static armourBlocks(body: string):
      { label: string; base64: string }[] | string {
    const blocks: { label: string; base64: string }[] = [];
    const pattern =
      /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----/g;
    let found = pattern.exec(body);
    while (found) {
      if (found[1] !== found[3]) {
        return 'a BEGIN ' + found[1] + ' line ends with END ' + found[3];
      }
      blocks.push({ label: found[1], base64: found[2] });
      found = pattern.exec(body);
    }
    return blocks;
  }

  /**
   * One PEM public key, as the OpenSSH line its bytes are.
   *
   * @param block - the block
   * @returns the line, or why it is refused
   */
  static opensshFromPem(block: { label: string; base64: string }): PemCheck {
    const der = PemFile.base64Bytes(PemFile.paddedBase64(block.base64));
    if (!der) {
      return PemFile.refused('its base64 is not valid');
    }
    if (block.label === 'OPENSSH PUBLIC KEY') {
      return PemFile.opensshBlob(der);
    }
    if (block.label === 'RSA PUBLIC KEY') {
      return PemFile.rsaPublic(der);
    }
    if (block.label === 'PUBLIC KEY' || block.label === 'EC PUBLIC KEY') {
      return PemFile.spkiToOpenssh(der);
    }
    return PemFile.refused('it holds ' + block.label +
                           ', not an OpenSSH public key');
  }

  /**
   * An OpenSSH wire blob, as one authorized-key line.
   *
   * @param der - the blob
   * @returns the line, or why it is refused
   */
  static opensshBlob(der: Uint8Array): PemCheck {
    const named = PemFile.sshString(der, 0);
    if (!named || !/^(ssh-|ecdsa-|sk-)/.test(named.text)) {
      return PemFile.refused('it is not an OpenSSH public key');
    }
    if (named.text.indexOf('-cert-') >= 0) {
      return PemFile.refused('it is an SSH certificate, not a public key');
    }
    return { ok: true, why: '',
             pem: named.text + ' ' + PemFile.base64Of(der) };
  }

  /**
   * A PKCS #1 RSA public key, as an `ssh-rsa` line.
   *
   * @param der - the bytes
   * @returns the line, or why it is refused
   */
  static rsaPublic(der: Uint8Array): PemCheck {
    const outer = PemFile.element(der, 0, der.length);
    const parts = outer ? PemFile.children(der, outer) : null;
    if (!outer || outer.tag !== 0x30 || outer.end !== der.length ||
        !parts || parts.length < 2 || parts[0].tag !== 0x02 ||
        parts[1].tag !== 0x02) {
      return PemFile.refused('its contents are not an RSA public key');
    }
    const blob = PemFile.concat([
      PemFile.sshBytes('ssh-rsa'),
      PemFile.mpint(der.subarray(parts[1].start, parts[1].end)),
      PemFile.mpint(der.subarray(parts[0].start, parts[0].end))
    ]);
    return { ok: true, why: '', pem: 'ssh-rsa ' + PemFile.base64Of(blob) };
  }

  /**
   * A subject public key, as the OpenSSH line of the algorithm it is.
   * Ed25519, RSA and the three NIST curves an SSH user CA signs.
   *
   * @param der - the bytes
   * @returns the line, or why it is refused
   */
  static spkiToOpenssh(der: Uint8Array): PemCheck {
    const outer = PemFile.element(der, 0, der.length);
    const parts = outer ? PemFile.children(der, outer) : null;
    if (!outer || outer.tag !== 0x30 || outer.end !== der.length ||
        !parts || parts.length !== 2 || parts[0].tag !== 0x30 ||
        parts[1].tag !== 0x03) {
      return PemFile.refused('its contents are not a subject public key');
    }
    const alg = PemFile.children(der, parts[0]);
    const bit = der.subarray(parts[1].start, parts[1].end);
    if (!alg || !alg.length || bit.length < 2 || bit[0] !== 0) {
      return PemFile.refused('its contents are not a subject public key');
    }
    const key = bit.subarray(1);
    if (PemFile.oidIs(der, alg[0], [0x2b, 0x65, 0x70])) {
      if (key.length !== 32) {
        return PemFile.refused('its Ed25519 key is not 32 bytes');
      }
      const blob = PemFile.concat([
        PemFile.sshBytes('ssh-ed25519'), PemFile.sshRaw(key)
      ]);
      return { ok: true, why: '',
               pem: 'ssh-ed25519 ' + PemFile.base64Of(blob) };
    }
    if (PemFile.oidIs(der, alg[0],
                      [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])) {
      return PemFile.rsaPublic(key);
    }
    if (PemFile.oidIs(der, alg[0],
                      [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]) &&
        alg.length > 1) {
      return PemFile.ecdsaPublic(der, alg[1], key);
    }
    return PemFile.refused('its algorithm is not an OpenSSH public key ' +
                           'this box can write; use the one-line form');
  }

  /**
   * An EC point, as an `ecdsa-sha2-*` line.
   *
   * @param der - the subject public key
   * @param curve - the named-curve OID
   * @param point - the uncompressed point
   * @returns the line, or why it is refused
   */
  static ecdsaPublic(der: Uint8Array, curve: DerElement,
                     point: Uint8Array): PemCheck {
    const names: { oid: number[]; name: string }[] = [
      { oid: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        name: 'nistp256' },
      { oid: [0x2b, 0x81, 0x04, 0x00, 0x22], name: 'nistp384' },
      { oid: [0x2b, 0x81, 0x04, 0x00, 0x23], name: 'nistp521' }
    ];
    const named = names.filter(function (one) {
      return PemFile.oidIs(der, curve, one.oid);
    })[0];
    if (!named || point.length < 2 || point[0] !== 0x04) {
      return PemFile.refused('its curve is not one an SSH user ' +
                             'certificate can certify');
    }
    const type = 'ecdsa-sha2-' + named.name;
    const blob = PemFile.concat([
      PemFile.sshBytes(type), PemFile.sshBytes(named.name),
      PemFile.sshRaw(point)
    ]);
    return { ok: true, why: '', pem: type + ' ' + PemFile.base64Of(blob) };
  }

  /**
   * The base64 of an OpenPGP armour, its headers and checksum skipped.
   *
   * @param interior - the text between the armour lines
   * @returns whether it is base64
   */
  static pgpPayloadOk(interior: string): boolean {
    const lines = String(interior).split(/\r?\n/).map(function (one) {
      return one.trim();
    }).filter(function (one) {
      return !!one && one.indexOf(':') < 0 && one.charAt(0) !== '=';
    });
    return !!PemFile.base64Bytes(PemFile.paddedBase64(lines.join('')));
  }

  /**
   * One OpenPGP armour, from its BEGIN line through its END line.
   *
   * @param body - the file
   * @param label - the armour's label
   * @returns the block as the file wrote it, or null
   */
  static pgpBlock(body: string, label: string): string | null {
    const begin = '-----BEGIN ' + label + '-----';
    const end = '-----END ' + label + '-----';
    const at = body.indexOf(begin);
    const to = body.indexOf(end);
    if (at < 0 || to < at) {
      return null;
    }
    return body.slice(at, to + end.length).trim();
  }

  /**
   * An ASCII-armored OpenPGP public key. The block is put back as the
   * file wrote it: a Version header and the checksum line stay, because
   * re-wrapping would not be the key GnuPG exported.
   *
   * @param body - the file's text
   * @returns the block, or why it is refused
   */
  static openpgpPublic(body: string): PemCheck {
    if (/-----BEGIN PGP PRIVATE KEY BLOCK-----/.test(body)) {
      return PemFile.refused('it holds a private key');
    }
    const label = 'PGP PUBLIC KEY BLOCK';
    const count = body.split('-----BEGIN ' + label + '-----').length - 1;
    if (count !== 1) {
      return PemFile.refused(count
        ? 'it holds ' + count + ' keys; choose a file holding one'
        : 'it holds no ' + label);
    }
    const block = PemFile.pgpBlock(body, label);
    if (!block) {
      return PemFile.refused('a BEGIN ' + label + ' line has no END');
    }
    const interior = block.slice(('-----BEGIN ' + label + '-----').length,
                                 block.length -
                                 ('-----END ' + label + '-----').length);
    if (!PemFile.pgpPayloadOk(interior)) {
      return PemFile.refused('its base64 is not valid');
    }
    return { ok: true, why: '', pem: block + '\n' };
  }

  /**
   * A clearsigned message. `BEGIN PGP SIGNED MESSAGE` has no matching
   * END; the signature inside it does. Both are required, and the text
   * is put back whole.
   *
   * @param body - the file's text
   * @returns the text, or why it is refused
   */
  static openpgpSigned(body: string): PemCheck {
    const text = String(body || '').replace(/^\uFEFF/, '').trim();
    if (text.indexOf('-----BEGIN PGP SIGNED MESSAGE-----') < 0) {
      return PemFile.refused('it holds no -----BEGIN PGP SIGNED MESSAGE-----');
    }
    const count = text.split('-----BEGIN PGP SIGNATURE-----').length - 1;
    if (count !== 1 || text.indexOf('-----END PGP SIGNATURE-----') < 0) {
      return PemFile.refused(count
        ? 'it holds ' + count + ' signatures; choose one signed message'
        : 'it holds no PGP signature block');
    }
    const sig = /-----BEGIN PGP SIGNATURE-----([\s\S]*?)-----END PGP SIGNATURE-----/
      .exec(text);
    if (!sig || !PemFile.pgpPayloadOk(sig[1])) {
      return PemFile.refused('its signature base64 is not valid');
    }
    return { ok: true, why: '', pem: text + '\n' };
  }

  /**
   * One `PUBLIC KEY` block, a subject public key in shape, re-armoured.
   *
   * @param body - the file's text
   * @returns the PEM, or why it is refused
   */
  static subjectPublicKey(body: string): PemCheck {
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(body)) {
      return PemFile.refused('it holds a private key');
    }
    const blocks = PemFile.armourBlocks(body);
    if (typeof blocks === 'string') {
      return PemFile.refused(blocks);
    }
    if (!blocks.length) {
      return PemFile.refused('it holds no PEM block (-----BEGIN PUBLIC ' +
                             'KEY-----)');
    }
    if (blocks.length > 1) {
      return PemFile.refused('it holds ' + blocks.length +
                             ' PEM blocks; choose a file holding one ' +
                             'PUBLIC KEY');
    }
    if (blocks[0].label !== 'PUBLIC KEY') {
      return PemFile.refused('it holds ' + blocks[0].label +
                             ', not PUBLIC KEY');
    }
    const der = PemFile.base64Bytes(blocks[0].base64);
    if (!der) {
      return PemFile.refused('its base64 is not valid');
    }
    const problem = PemFile.spkiProblem(der);
    if (problem) {
      return PemFile.refused(problem);
    }
    return { ok: true, why: '',
             pem: PemFile.pem('PUBLIC KEY', blocks[0].base64) };
  }

  /**
   * Why DER is not a subject public key, or '' where it is one in shape.
   *
   * @param der - the bytes
   * @returns the reason, or ''
   */
  static spkiProblem(der: Uint8Array): string {
    const outer = PemFile.element(der, 0, der.length);
    if (!outer || outer.tag !== 0x30 || outer.end !== der.length) {
      return 'its contents are not a DER subject public key';
    }
    const parts = PemFile.children(der, outer);
    if (!parts || parts.length !== 2 || parts[0].tag !== 0x30 ||
        parts[1].tag !== 0x03) {
      return 'it is not a subject public key (RFC 5280 section 4.1)';
    }
    return '';
  }

  /**
   * One DER element at `at`, or null where it does not fit in `limit`.
   *
   * @param der - the bytes
   * @param at - where the element starts
   * @param limit - where its parent ends
   * @returns the element
   */
  static element(der: Uint8Array, at: number,
                 limit: number): DerElement | null {
    if (at + 2 > limit) {
      return null;
    }
    const tag = der[at];
    if ((tag & 0x1f) === 0x1f) {
      return null;
    }
    let length = der[at + 1];
    let start = at + 2;
    if (length & 0x80) {
      const octets = length & 0x7f;
      if (octets < 1 || octets > 4 || start + octets > limit) {
        return null;
      }
      length = 0;
      for (let i = 0; i < octets; i++) {
        length = length * 256 + der[start + i];
      }
      start += octets;
      if (length < 128) {
        return null;
      }
    }
    if (start + length > limit) {
      return null;
    }
    return { tag: tag, start: start, end: start + length };
  }

  /**
   * The children of a constructed element, or null where they do not fill
   * it exactly.
   *
   * @param der - the bytes
   * @param parent - the element
   * @returns the children
   */
  static children(der: Uint8Array, parent: DerElement): DerElement[] | null {
    const out: DerElement[] = [];
    let at = parent.start;
    while (at < parent.end) {
      const one = PemFile.element(der, at, parent.end);
      if (!one) {
        return null;
      }
      out.push(one);
      at = one.end;
    }
    return at === parent.end ? out : null;
  }

  /**
   * The outer SEQUENCE of three a signed object is, or why it is not.
   *
   * @param der - the bytes
   * @param what - what it should be, for the reason
   * @returns its three parts, or a reason
   */
  static signed(der: Uint8Array, what: string): DerElement[] | string {
    const outer = PemFile.element(der, 0, der.length);
    if (!outer || outer.tag !== 0x30 || outer.end !== der.length) {
      return 'its contents are not a DER ' + what;
    }
    const parts = PemFile.children(der, outer);
    if (!parts || parts.length !== 3 || parts[0].tag !== 0x30 ||
        parts[1].tag !== 0x30 || parts[2].tag !== 0x03) {
      return 'its contents are not a signed ' + what;
    }
    return parts;
  }

  /**
   * Why DER is not an X.509 certificate, or '' where it is one in shape.
   *
   * @param der - the bytes
   * @returns the reason, or ''
   */
  static certificateProblem(der: Uint8Array): string {
    const parts = PemFile.signed(der, 'X.509 certificate');
    if (typeof parts === 'string') {
      return parts;
    }
    const tbs = PemFile.children(der, parts[0]);
    if (!tbs) {
      return 'its tbsCertificate is malformed';
    }
    const fields = tbs.length && tbs[0].tag === 0xa0 ? tbs.slice(1) : tbs;
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo.
    if (fields.length < 6 || fields[0].tag !== 0x02 ||
        fields[1].tag !== 0x30 || fields[2].tag !== 0x30 ||
        fields[3].tag !== 0x30 || fields[4].tag !== 0x30 ||
        fields[5].tag !== 0x30) {
      return 'it is not an X.509 certificate (RFC 5280 section 4.1)';
    }
    const validity = PemFile.children(der, fields[3]);
    if (!validity || validity.length !== 2 ||
        !validity.every(function (one) {
          return one.tag === 0x17 || one.tag === 0x18;
        })) {
      return 'its validity is not two times';
    }
    return '';
  }

  /**
   * Why DER is not a PKCS #10 request, or '' where it is one in shape.
   *
   * @param der - the bytes
   * @returns the reason, or ''
   */
  static requestProblem(der: Uint8Array): string {
    const parts = PemFile.signed(der, 'certificate request');
    if (typeof parts === 'string') {
      return parts;
    }
    const info = PemFile.children(der, parts[0]);
    // version, subject, subjectPKInfo, attributes [0].
    if (!info || info.length !== 4 || info[0].tag !== 0x02 ||
        info[0].end - info[0].start !== 1 || der[info[0].start] !== 0 ||
        info[1].tag !== 0x30 || info[2].tag !== 0x30 ||
        info[3].tag !== 0xa0) {
      return 'it is not a PKCS #10 certificate request (RFC 2986 ' +
        'section 4)';
    }
    return '';
  }

  /**
   * Wires every `input[data-pem-file]` in the document: a chosen file is
   * read, checked as its `data-pem-kind`, and put in the box its
   * `data-pem-file` names, or refused in the note `data-pem-note` names.
   *
   * @param doc - the document
   * @param t - the page's translator
   * @returns nothing
   */
  static wire(doc: Json, t: Json): void {
    const inputs = doc && doc.querySelectorAll
      ? doc.querySelectorAll('input[data-pem-file]') : [];
    for (let i = 0; i < inputs.length; i++) {
      const input = inputs[i];
      input.addEventListener('change', function (): void {
        PemFile.read(doc, input, t);
      });
    }
  }

  /**
   * Reads one chosen file into its box.
   *
   * @param doc - the document
   * @param input - the file input
   * @param t - the page's translator
   * @returns a promise that settles once the box or the note is written
   */
  static read(doc: Json, input: Json, t: Json): Promise<void> {
    const file = input && input.files && input.files[0];
    const box = doc.getElementById(String(input.getAttribute('data-pem-file')));
    const note = doc.getElementById(String(input.getAttribute('data-pem-note')));
    const kind = String(input.getAttribute('data-pem-kind') || 'certificate');
    const say = function (key: string, values: Json, bad: boolean): void {
      if (note) {
        note.textContent = t.text(key, values);
        note.className = bad ? 'note bad' : 'note';
      }
    };
    if (!file || !box) {
      return Promise.resolve();
    }
    const name = String(file.name || '');
    if (Number(file.size) > PemFile.MAX_BYTES) {
      say('portalTokens.piv.fileRefused',
          { name: name, why: 'the file is larger than 64 KiB' }, true);
      input.value = '';
      return Promise.resolve();
    }
    return Promise.resolve(file.text()).then(function (text: string) {
      const checked = PemFile.check(text, kind);
      if (checked.ok) {
        // Each of a set's files is added to the ones before it (#3148).
        box.value = (kind === 'certificates' && box.value.trim()
          ? box.value.trim() + '\n' : '') + checked.pem;
        // An OpenSSH line and a clearsign are not PEM. The note for those
        // does not call them one.
        const readKey = kind === 'openssh-public' || kind === 'openpgp-signed'
          ? 'portalTokens.file.read' : 'portalTokens.piv.fileRead';
        say(readKey, { name: name }, false);
      } else {
        say('portalTokens.piv.fileRefused',
            { name: name, why: checked.why }, true);
      }
      input.value = '';
    }, function (e: Json) {
      say('portalTokens.piv.fileRefused',
          { name: name, why: String((e && e.message) || e) }, true);
      input.value = '';
    });
  }
}

export = PemFile;
