// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: credential_text.ts
//
// ---------------------------------------------------------------------------
// WHAT A LOG LINE AND AN AUDIT ROW SAY OF A NAME OR A FILTER A CLIENT SENT:
// the text, without the value it gives a credential attribute (2026-12-30).
//
// **THE PARSED DN IS WHAT IS READ.** `typesOf()` and `shown()` work from it,
// because the text of a DN does not always say where a value ends: the
// library writes a backslash in a value as it is. `scanned()` puts what
// `shown()` made in the place of each name of the request, and in a text that
// came with no parsed DN it drops what follows a credential's name rather
// than guess where the value ends.
//
// **EVERY FUNCTION HERE IS LINEAR IN WHAT IT READS, AND HAS TO STAY SO.** A
// client that has not bound yet chooses these texts, up to
// `ldap.maxMessageBytesBeforeBind`, and the directory answers on one thread.
// They are scans written out rather than expressions, whose cost on the worst
// input is easy to get wrong. `tests/ldap_credential_text.js` compares the
// time at one length and at four times it.
//
// No Entering/Leaving pair in any of them: each is asked for every operation,
// some for every name in it, and the pair would drown the log.
//
// `credential` below answers whether an attribute name, in any spelling, is a
// credential's; `ldap_server.js` gives its own. A leaf: nothing is required.
// ---------------------------------------------------------------------------

// The value left out.
const WITHHELD = '(withheld)';

type Asks = (name: string) => boolean;

// At how many `=` of one text the known names are looked for.
const KNOWN_TRIES = 32;

/** A name's text, what is shown of it, and where its first `=` is. */
interface KnownText {
  raw: string;
  shown: string;
  at: number;
}

/** The library's parsed DN, as far as it is read here. */
interface ParsedDn {
  length: number;
  rdnAt(index: number): { keys(): Iterable<string>; toString(): string };
}

/**
 * Names and filters of a client, without the credentials in them.
 */
class CredentialText {
  static readonly WITHHELD = WITHHELD;

  /**
   * The attribute types a DN is made of, lower-cased.
   *
   * @param dn - the parsed DN
   * @returns a list for each RDN
   */
  static typesOf(dn: ParsedDn): string[][] {
    const out: string[][] = [];
    for (let i = 0; i < dn.length; i++) {
      const types: string[] = [];
      for (const type of dn.rdnAt(i).keys()) {
        types.push(String(type).toLowerCase());
      }
      out.push(types);
    }
    return out;
  }

  /**
   * Tells whether any type of `typesOf()` is one asked about.
   *
   * @param types - the types, a list for each RDN
   * @param asks - the question
   * @returns true when one is
   */
  static names(types: string[][], asks: Asks): boolean {
    return types.some(function (rdn) {
      return rdn.some(asks);
    });
  }

  /**
   * A DN's text without the values of an RDN that names a credential. Every
   * value of that RDN is left out.
   *
   * @param dn - the parsed DN
   * @param credential - whether a name is a credential's
   * @returns the text
   */
  static shown(dn: ParsedDn, credential: Asks): string {
    const out: string[] = [];
    for (let i = 0; i < dn.length; i++) {
      const rdn = dn.rdnAt(i);
      const types = Array.from(rdn.keys());
      out.push(!types.some(credential) ? rdn.toString()
        : types.map(function (type) {
          return type + '=' + WITHHELD;
        }).join('+'));
    }
    return out.join(',');
  }

  // Whether a character may be in an attribute type or its options.
  private static inName(code: number): boolean {
    return (code >= 97 && code <= 122) || (code >= 65 && code <= 90) ||
      (code >= 48 && code <= 57) || code === 45 || code === 46 || code === 59;
  }

  /**
   * A name whose text may be shown, for `scanned()`.
   *
   * @param raw - the text as the client's name reads
   * @param shown - the text to show in its place
   * @returns the pair, and where the first `=` of `raw` is
   */
  static known(raw: string, shown: string): KnownText {
    return { raw: raw, shown: shown, at: raw.indexOf('=') };
  }

  // Which known name a text holds around its `=` at `at`, whole: a longer
  // name that only begins or ends like one is not it.
  private static knownAt(text: string, at: number, floor: number,
                         known: KnownText[]): KnownText | null {
    for (const one of known) {
      const begin = at - one.at;
      const end = begin + one.raw.length;
      if (one.at > 0 && begin >= floor &&
          (begin === 0 ||
           !CredentialText.inName(text.charCodeAt(begin - 1))) &&
          (end >= text.length ||
           !CredentialText.inName(text.charCodeAt(end))) &&
          text.startsWith(one.raw, begin)) {
        return one;
      }
    }
    return null;
  }

  /**
   * A text for a log line or an audit row. Each known name in it reads as it
   * may be shown; the rest is looked through for a credential's name before
   * any `=`, and the text ends at the first there is, because without the
   * parsed DN nothing says where the value ends.
   *
   * @param value - the text
   * @param credential - whether a name is a credential's
   * @param known - the names the request was parsed into, the longest first
   * @returns the text to show
   */
  static scanned(value: unknown, credential: Asks,
                 known: KnownText[] = []): string {
    const text = String(value === undefined || value === null ? '' : value);
    const out: string[] = [];
    let copied = 0;
    // Each character is read once going forward and, before an `=`, at most
    // once going back: never past `floor`. A known name is compared at no
    // more than KNOWN_TRIES places, or a name of many `=` would be compared
    // whole at each of them.
    let floor = 0;
    let tries = known.length ? KNOWN_TRIES : 0;
    for (let at = text.indexOf('='); at >= 0; at = text.indexOf('=', floor)) {
      const one = tries-- > 0
        ? CredentialText.knownAt(text, at, floor, known) : null;
      if (one) {
        floor = at - one.at + one.raw.length;
        out.push(text.slice(copied, at - one.at), one.shown);
        copied = floor;
        continue;
      }
      let end = at;
      while (end > floor && text.charCodeAt(end - 1) <= 32) {
        end--;
      }
      let start = end;
      while (start > floor &&
             CredentialText.inName(text.charCodeAt(start - 1))) {
        start--;
      }
      floor = at + 1;
      if (start < end &&
          CredentialText.anyNamed(text, start, end, credential)) {
        out.push(text.slice(copied, floor), WITHHELD);
        return out.join('');
      }
    }
    out.push(text.slice(copied));
    return out.join('');
  }

  // Whether what stands before an `=` is a credential's name. A `;` begins an
  // option, and in an old form of a DN the next RDN; and an escaped separator
  // (`\2c`) leaves its two digits in front of the name.
  private static anyNamed(text: string, start: number, end: number,
                          credential: Asks): boolean {
    const name = text.slice(start, end);
    return name.split(';').some(credential) ||
      (start > 0 && text.charCodeAt(start - 1) === 92 &&
       credential(name.slice(2)));
  }

  /**
   * A search filter's text (RFC 4515) without a value sought in a credential
   * attribute, which is a guess at one. An item with no attribute, only a
   * matching rule, asks for its value in every attribute, a credential's
   * among them; and a value that is a DN is read as `scanned()` reads one. A
   * value ends at a parenthesis, which is escaped inside one.
   *
   * @param value - the filter's text
   * @param credential - whether a name is a credential's
   * @returns the text
   */
  static filter(value: unknown, credential: Asks): string {
    const text = String(value === undefined || value === null ? '' : value);
    const out: string[] = [];
    let copied = 0;
    let item = -1;
    let name = -1;
    let given = -1;
    for (let at = 0; at <= text.length; at++) {
      const code = at < text.length ? text.charCodeAt(at) : 41;
      if (code === 40 || code === 41) {
        const sought = given >= 0 ? text.slice(given, at) : '*';
        const shown = sought === '*' ? sought
          : text.charCodeAt(item) === 58 ||
            text.slice(item, name).split(':').some(credential) ? WITHHELD
            : CredentialText.scanned(sought, credential);
        if (shown !== sought) {
          out.push(text.slice(copied, given), shown);
          copied = at;
        }
        item = code === 40 ? at + 1 : -1;
        name = -1;
        given = -1;
      } else if (item >= 0 && given < 0) {
        if (code === 61) {
          given = at + 1;
          name = name < 0 ? at : name;
        } else if (name < 0 && (code === 126 || code === 60 || code === 62)) {
          name = at;
        }
      }
    }
    out.push(text.slice(copied));
    return out.join('');
  }

  /**
   * What a listener's error says in the log. A message that could not be read
   * is quoted by the library, and may hold a DN with anything in it, so only
   * the connection it came on is named. An error of the socket has a code.
   *
   * @param err - the error
   * @returns the text
   */
  static ofListenerError(err: any): string {
    const cause = err && typeof err.cause === 'function' ? err.cause() : null;
    const message = String((err && err.message) || '');
    if ((err && err.code) || (cause && cause.code)) {
      return message;
    }
    const start = 'Parser error for ';
    let id = '';
    if (message.startsWith(start)) {
      const end = message.indexOf(' ', start.length);
      id = message.slice(start.length, end < 0 ? message.length : end);
      id = id.endsWith(':') ? id.slice(0, -1) : id;
    }
    return 'a message' + (id && id.length < 80 ? ' from ' + id : '') +
      ' could not be read (its text is not logged)';
  }
}

export = CredentialText;
