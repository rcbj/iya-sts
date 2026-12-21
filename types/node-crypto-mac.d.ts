// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// ---------------------------------------------------------------------------
// crypto.createMac(), OpenSSL's EVP_MAC (#2493).
//
// Node 24.22.0 added it; the @types/node this repository checks against
// (24.13.5) predates it. `common/crypto.js` computes KMAC256 with it
// (draft-ietf-jose-pqc-kem-05's derivation, #2459), and until this file the
// call carried a @ts-ignore, which also hid any misuse. Declared here as
// node documents it and only as far as this service uses it. When the
// declarations catch up, this file is deleted.
// ---------------------------------------------------------------------------
import 'crypto';

declare module 'crypto' {
  /** The options a MAC takes; KMAC reads both. */
  interface MacOptions {
    /** The output length in octets. */
    outputLength?: number;
    /** KMAC's customization string S. */
    customization?: Buffer | Uint8Array;
  }

  /** A MAC being computed. */
  interface Mac {
    /** Adds data to the MAC. */
    update(data: Buffer | Uint8Array | string): Mac;
    /** Ends the computation and answers the MAC. */
    final(): Buffer;
  }

  /**
   * Creates a MAC of the named OpenSSL algorithm (`kmac128`, `kmac256`, ...).
   *
   * @param algorithm - the algorithm's name
   * @param key - the key
   * @param options - the output length and customization
   * @returns the MAC
   */
  function createMac(algorithm: string, key: Buffer | Uint8Array | KeyObject,
                     options?: MacOptions): Mac;
}
