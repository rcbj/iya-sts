// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: assertion_subject.ts
//
// WHOSE AN ASSERTION OF THIS REALM'S IS, SAID IN ITS ID.
//
// A NameID is a name, and a name may be given to somebody else. An assertion
// issued on a sign-on session says whose it is through that session; one
// issued by the token service, or over GNAP, has none. So the ID carries a
// digest of itself and of the subject its NameID named at the issue, inside
// the signature: `_<32 hex>.p<32 hex>`, before a cell's tag. Whoever has the
// name when the assertion comes back is its person or is not, whatever
// process or cell is asked, and nothing is stored. It says nothing to
// somebody who does not hold the subject already, and an ID stays opaque.
//
// An assertion about nobody the directory held has none, and says nothing.
//
// AND THAT ITS SUBJECT WAS NEVER VERIFIED, SAID IN AN ATTRIBUTE. In
// development the token service issues a token about whoever a token it did
// not verify names. The JWT it issues says so in `sts_unverified_subject`,
// and an assertion says the same in an attribute of that name, signed with
// the rest. A relying party that does not know the attribute ignores it, as
// it ignores the `delegates` one; every reader of an assertion in this
// service asks `unverified()` and signs nobody in on one that has it.

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');

const { log } = helpers;

const STAMPED = /^(_[0-9a-f]{32})\.p([0-9a-f]{32})/;

/**
 * The subject an assertion was issued about, as a digest in its ID.
 */
class AssertionSubject {
  /** The attribute that says an assertion's subject was not verified. */
  static readonly UNVERIFIED = 'sts_unverified_subject';
  /** Its AttributeNamespace in a SAML 1.1 assertion. */
  static readonly UNVERIFIED_NAMESPACE = 'urn:iya:sts:subject';

  /**
   * Whether an assertion says that its subject was not verified.
   *
   * @param assertion - the assertion element, whose signature verified
   * @returns true where it carries the attribute, whatever its value
   */
  static unverified(assertion: any): boolean {
    log.debug("Entering AssertionSubject.unverified().");
    const all = assertion && assertion.getElementsByTagNameNS
      ? assertion.getElementsByTagNameNS('*', 'Attribute') : [];
    let out = false;
    for (let i = 0; i < all.length; i += 1) {
      out = out || (all[i].getAttribute('Name') ||
        all[i].getAttribute('AttributeName')) === AssertionSubject.UNVERIFIED;
    }
    log.debug("Leaving AssertionSubject.unverified(). " + out);
    return out;
  }

  private static digestOf(id: string, sub: string): string {
    log.debug("Entering AssertionSubject.digestOf().");
    log.debug("Leaving AssertionSubject.digestOf().");
    return stsCrypto.digest('sha256', id + '|' + sub.toLowerCase(), 'hex')
      .slice(0, 32);
  }

  /**
   * The ID of a new assertion that names a person.
   *
   * @param id - a fresh ID, before a cell's tag
   * @param name - the NameID
   * @returns the ID, saying whose it is where the directory holds them
   * @throws what the directory threw, where it cannot be read
   */
  static stamp(id: string, name: string): string {
    log.debug("Entering AssertionSubject.stamp().");
    const sub = String(helpers.subjectForNameOrThrow(name) || '');
    log.debug("Leaving AssertionSubject.stamp(). " + !!sub);
    return sub ? id + '.p' + AssertionSubject.digestOf(id, sub) : id;
  }

  /**
   * Whether an assertion was issued about a subject.
   *
   * @param id - the ID of an assertion whose signature verified
   * @param sub - the subject, of whoever has its NameID now
   * @returns true or false, or null where the ID does not say
   */
  static isAbout(id: string, sub: string): boolean | null {
    log.debug("Entering AssertionSubject.isAbout().");
    const said = STAMPED.exec(String(id || ''));
    log.debug("Leaving AssertionSubject.isAbout(). " + !!said);
    return said ? AssertionSubject.digestOf(said[1], String(sub || '')) ===
      said[2] : null;
  }
}

export = AssertionSubject;
