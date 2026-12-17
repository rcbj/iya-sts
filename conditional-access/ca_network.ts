// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_network.ts
//
// ---------------------------------------------------------------------------
// WHICH NAMED NETWORK AN ADDRESS IS IN (#1396).
//
// The PDP has no CIDR function. Membership is computed here and the PDP
// is asked only whether the matched names include the one the condition
// named — an ordinary string bag, which it already decides. An address
// that is missing or not an IPv4 address is null, not "matches nothing":
// a deny-if-in-this-network would otherwise miss, and a miss is a permit.
// IPv4 is the surface the tests exercise. Anything else is unparseable.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');

const log = helpers.log;

/**
 * IPv4 CIDR membership for conditional access. No new dependency.
 */
class CaNetwork {
  /**
   * An IPv4 address as an unsigned 32-bit number.
   *
   * @param text - dotted quad, with no port and no zone
   * @returns the address, or null
   */
  static ipv4(text: string): number | null {
    log.debug('Entering CaNetwork.ipv4().');
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(
      String(text || '').trim());
    if (!match) {
      log.debug('Leaving CaNetwork.ipv4(). Not an address.');
      return null;
    }
    const octets = [1, 2, 3, 4].map(function (index) {
      return parseInt(match[index], 10);
    });
    if (octets.some(function (one) {
      return one > 255;
    })) {
      log.debug('Leaving CaNetwork.ipv4(). An octet is past 255.');
      return null;
    }
    log.debug('Leaving CaNetwork.ipv4().');
    return (((octets[0] << 24) | (octets[1] << 16) |
             (octets[2] << 8) | octets[3]) >>> 0);
  }

  /**
   * Whether `ip` is inside `cidr`.
   *
   * A prefix of 0 matches every address. A shift of 32 is a shift of 0
   * in JavaScript, so that prefix is not computed with `<<`.
   *
   * @param cidr - `a.b.c.d` or `a.b.c.d/len`
   * @param ip - the address from `ipv4`
   * @returns false when `cidr` itself does not parse
   */
  static contains(cidr: string, ip: number): boolean {
    log.debug('Entering CaNetwork.contains().');
    const parts = String(cidr || '').trim().split('/');
    const base = CaNetwork.ipv4(parts[0]);
    const prefix = parts.length === 1 ? 32 : parseInt(parts[1], 10);
    if (base === null || parts.length > 2 ||
        !isFinite(prefix) || Math.floor(prefix) !== prefix ||
        prefix < 0 || prefix > 32) {
      log.debug('Leaving CaNetwork.contains(). Not a network.');
      return false;
    }
    const mask = prefix === 0 ? 0 :
      ((0xffffffff << (32 - prefix)) >>> 0);
    const inside = (ip & mask) === (base & mask);
    log.debug('Leaving CaNetwork.contains(). ' + inside);
    return inside;
  }

  /**
   * The names of the networks `address` falls in.
   *
   * @param address - the request address, or ''
   * @param networks - `{ name, cidr }` rows taken from the policies
   * @returns the matched names (possibly none), or null when the address
   *   cannot be tested
   */
  static matchedNames(address: string,
                      networks: { name: string, cidr: string }[]):
      string[] | null {
    log.debug('Entering CaNetwork.matchedNames().');
    const ip = CaNetwork.ipv4(address);
    if (ip === null) {
      log.debug('Leaving CaNetwork.matchedNames(). No address.');
      return null;
    }
    const names: string[] = [];
    (networks || []).forEach(function (one) {
      if (!one || !one.name) {
        return;
      }
      if (CaNetwork.contains(one.cidr, ip) &&
          names.indexOf(one.name) < 0) {
        names.push(one.name);
      }
    });
    log.debug('Leaving CaNetwork.matchedNames(). ' + names.length);
    return names;
  }

  /**
   * One condition value as a named network.
   *
   * A string is `name=cidr`. An object is `{ name, cidr }`. The name is
   * what the PDP later sees; the CIDR is only used here.
   *
   * @param value - the value a condition carried
   * @returns the pair, or null
   */
  static named(value: unknown): { name: string, cidr: string } | null {
    log.debug('Entering CaNetwork.named().');
    let name = '';
    let cidr = '';
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const row = value as { name?: unknown, cidr?: unknown };
      name = String(row.name == null ? '' : row.name).trim();
      cidr = String(row.cidr == null ? '' : row.cidr).trim();
    } else {
      const text = String(value == null ? '' : value);
      const at = text.indexOf('=');
      if (at <= 0) {
        log.debug('Leaving CaNetwork.named(). No name.');
        return null;
      }
      name = text.slice(0, at).trim();
      cidr = text.slice(at + 1).trim();
    }
    if (!name || CaNetwork.ipv4(cidr.split('/')[0]) === null) {
      log.debug('Leaving CaNetwork.named(). Incomplete.');
      return null;
    }
    const prefix = cidr.indexOf('/') < 0 ? 32 :
      parseInt(cidr.split('/')[1], 10);
    if (!(prefix >= 0 && prefix <= 32)) {
      log.debug('Leaving CaNetwork.named(). Bad prefix.');
      return null;
    }
    log.debug('Leaving CaNetwork.named().');
    return { name: name, cidr: cidr };
  }
}

export = CaNetwork;
