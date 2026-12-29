// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: dns_over_https.ts
//
// ---------------------------------------------------------------------------
// A TXT ANSWER A VALIDATING RESOLVER VOUCHES FOR (#3513, RFC 8484).
//
// The system's resolver says nothing of DNSSEC, and its answer comes over a
// path nobody authenticated. This asks the resolver an administrator named,
// over HTTPS, and reads what it says of the answer: the AD bit (RFC 6840
// section 5.7) is Secure, and its absence is Insecure ONLY because the
// setting's own words are that the resolver validates every answer.
//
// It is dialled under `federation_http.ts`'s policy like any other address.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');

type Json = any;

interface TxtAnswer {
  // The query was answered, whether or not there are records.
  ok: boolean;
  // Why there is no answer: 'validation' is one DNSSEC may have refused.
  why: '' | 'failed' | 'validation';
  secure: boolean;
  texts: string[];
  // How long the answer, or its absence, may be held, in seconds.
  ttl: number;
}

const { log } = helpers;

const TXT = 16;
const CNAME = 5;
const SOA = 6;
const OPT = 41;

/** Asks one resolver for TXT records over HTTPS. */
class DnsOverHttps {
  private static none(why: 'failed' | 'validation'): TxtAnswer {
    log.debug("Entering DnsOverHttps.none().");
    log.debug("Leaving DnsOverHttps.none(). " + why);
    return { ok: false, why: why, secure: false, texts: [], ttl: 0 };
  }

  /**
   * One TXT query (RFC 1035 section 4), asking to be told whether the
   * answer was validated.
   *
   * @param name - the name, in A-labels
   * @returns the message
   */
  static query(name: string): Buffer {
    log.debug("Entering DnsOverHttps.query().");
    const labels = name.split('.').map(function (label): Buffer {
      const bytes = Buffer.from(label, 'latin1');
      return Buffer.concat([Buffer.from([bytes.length]), bytes]);
    });
    log.debug("Leaving DnsOverHttps.query().");
    return Buffer.concat([
      // No id (RFC 8484 section 4.1), recursion desired, AD wanted.
      Buffer.from([0, 0, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1]),
      ...labels, Buffer.from([0, 0, TXT, 0, 1]),
      // EDNS(0), with DO.
      Buffer.from([0, 0, OPT, 0x10, 0, 0, 0, 0x80, 0, 0, 0])]);
  }

  // A name at `at`, and where the message goes on after it. A pointer has to
  // go backwards, so a loop is not followed.
  private static name(message: Buffer, at: number): [string, number] {
    // No Entering/Leaving pair: once per record of an answer, on a hot path.
    const labels: string[] = [];
    let here = at;
    let next = -1;
    for (;;) {
      const length = message.readUInt8(here);
      if (length === 0) {
        break;
      }
      if ((length & 0xc0) === 0xc0) {
        const to = message.readUInt16BE(here) & 0x3fff;
        if (to >= here) {
          throw new RangeError('a name that points forwards');
        }
        next = next < 0 ? here + 2 : next;
        here = to;
      } else if (length > 63 || here + 1 + length > message.length) {
        throw new RangeError('a label that is not one');
      } else {
        labels.push(message.toString('latin1', here + 1, here + 1 + length));
        here += 1 + length;
      }
    }
    return [labels.join('.').toLowerCase(), next < 0 ? here + 1 : next];
  }

  /**
   * Reads the answer to one query.
   *
   * @param message - the response
   * @param name - the name that was asked for
   * @returns the answer
   */
  static read(message: Buffer, name: string): TxtAnswer {
    log.debug("Entering DnsOverHttps.read().");
    let out = DnsOverHttps.none('failed');
    try {
      const flags = message.readUInt16BE(2);
      const counts = [4, 6, 8, 10].map(function (at): number {
        return message.readUInt16BE(at);
      });
      const [asked, after] = DnsOverHttps.name(message, 12);
      let at = after + 4;
      let code = flags & 0x0f;
      const rows: Json[] = [];
      for (let i = 0; i < counts[1] + counts[2] + counts[3]; i++) {
        const [owner, head] = DnsOverHttps.name(message, at);
        const type = message.readUInt16BE(head);
        const ttl = message.readUInt32BE(head + 4);
        const size = message.readUInt16BE(head + 8);
        const from = head + 10;
        if (from + size > message.length) {
          throw new RangeError('a record past the end');
        }
        if (type === OPT) {
          code += (ttl >>> 24) << 4;
        } else {
          rows.push({ owner: owner, type: type, from: from, size: size,
            // RFC 2181 section 8: one with the top bit set is zero.
            ttl: ttl > 0x7fffffff ? 0 : ttl, answer: i < counts[1] });
        }
        at = from + size;
      }
      const whole = (flags & 0x8000) !== 0 && (flags & 0x0200) === 0 &&
        counts[0] === 1 && asked === name.toLowerCase() &&
        message.readUInt16BE(after) === TXT;
      if (whole && (code === 0 || code === 3)) {
        out = DnsOverHttps.answer(message, rows, asked,
                                  (flags & 0x0020) !== 0);
      } else if (whole && code === 2) {
        // RFC 8914 section 1: a SERVFAIL may be a validation that failed.
        out = DnsOverHttps.none('validation');
      }
    } catch (e) {
      log.debug("Caught in DnsOverHttps.read(): " +
        ((e && (e as Error).message) || e));
      out = DnsOverHttps.none('failed');
    }
    log.debug("Leaving DnsOverHttps.read(). " + out.ok);
    return out;
  }

  private static answer(message: Buffer, rows: Json[], asked: string,
      secure: boolean): TxtAnswer {
    log.debug("Entering DnsOverHttps.answer().");
    const ttls: number[] = [];
    let owner = asked;
    // An alias is followed as often as there are records.
    rows.forEach(function (): void {
      const alias = rows.filter(function (one): boolean {
        return one.answer && one.type === CNAME && one.owner === owner;
      })[0];
      if (alias) {
        ttls.push(alias.ttl);
        owner = DnsOverHttps.name(message, alias.from)[0];
      }
    });
    const found = rows.filter(function (one): boolean {
      return one.answer && one.type === TXT && one.owner === owner;
    });
    const texts = found.map(function (one): string {
      ttls.push(one.ttl);
      let text = '';
      for (let at = one.from; at < one.from + one.size;) {
        const length = message.readUInt8(at);
        if (at + 1 + length > one.from + one.size) {
          throw new RangeError('a string past the end of its record');
        }
        text += message.toString('latin1', at + 1, at + 1 + length);
        at += 1 + length;
      }
      return text;
    });
    if (!found.length) {
      // RFC 2308 section 5: the zone's own word for how long.
      rows.forEach(function (one): void {
        if (!one.answer && one.type === SOA) {
          ttls.push(Math.min(one.ttl,
            message.readUInt32BE(one.from + one.size - 4)));
        }
      });
    }
    log.debug("Leaving DnsOverHttps.answer(). " + texts.length);
    return { ok: true, why: '', secure: secure, texts: texts,
             ttl: ttls.length ? Math.min.apply(null, ttls) : 0 };
  }

  /**
   * Asks a resolver for the TXT records of a name. Never rejects.
   *
   * @param resolver - the resolver's https URL
   * @param name - the name, in A-labels
   * @returns a promise of the answer
   */
  static async txt(resolver: string, name: string): Promise<TxtAnswer> {
    log.debug("Entering DnsOverHttps.txt().");
    if (!/^https:/.test(resolver)) {
      log.debug("Leaving DnsOverHttps.txt(). No resolver.");
      return DnsOverHttps.none('failed');
    }
    const url = new URL(resolver);
    url.searchParams.set('dns', DnsOverHttps.query(name)
      .toString('base64url'));
    const got: Json = await require('../federation/federation_http')
      .fetchPublished(url.href, { accept: 'application/dns-message',
        maxBytes: CommonProperties.DNS_MESSAGE_MAX });
    if (!got.ok || got.status !== HttpStatus.OK ||
        !/^application\/dns-message\s*(;|$)/i.test(got.contentType)) {
      log.debug("Leaving DnsOverHttps.txt(). " + got.why);
      return DnsOverHttps.none('failed');
    }
    const out = DnsOverHttps.read(got.body, name);
    // RFC 8484 section 5.1: what a cache on the way held it for is gone.
    const age = Number((got.headers || {}).age);
    out.ttl = Math.max(0, out.ttl - (age > 0 ? age : 0));
    log.debug("Leaving DnsOverHttps.txt(). " + out.ok);
    return out;
  }
}

export = DnsOverHttps;
