// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: localized_text.ts
//
// ---------------------------------------------------------------------------
// LANGUAGE-TAGGED TEXT AN APPLICATION HOLDS (#1329).
//
// Two attributes, one grammar each, because a page's language is chosen in
// the browser and a redraw does not ask the server again. The server stores
// every translation and hands the page the list; `common/web_localized.ts`
// picks. The untagged string — a permission's description, a type's, a
// client's name and its three https URIs — stays where it was and is the
// fallback when no translation matches.
//
//   oauthLocalizedDescription
//     `kind key tag text`
//     kind is permission, scope or type. key is the permission's NAME, the
//     scope token, or the access type's name. tag is BCP 47, stored
//     canonical. text is the rest.
//
//   oauthLocalizedClientMetadata
//     `member tag value`
//     member is client_name, logo_uri, policy_uri or tos_uri. A tagged
//     client_name is at most 256 characters. The three URIs are one
//     absolute https URL, the same rule as the untagged members
//     (STS-REG-0365's rule, refused here as STS-REG-0377).
//
// A write through this service is checked (STS-REG-0376, STS-REG-0377). An
// ldapmodify is not, and a reader skips a value it cannot parse or that
// carries an operator error code — a code on the consent screen would be a
// code sent. The refusal sentences quote neither the value nor the code.
//
// This module requires `helpers` and, when a built-in OpenID Connect scope
// is drawn, `i18n`. It requires nothing that requires `applications.js`,
// which is what requires it.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');

const log = helpers.log;

interface DescriptionParsed {
  kind: string;
  key: string;
  tag: string;
  text: string;
}

interface MetadataParsed {
  member: string;
  tag: string;
  value: string;
}

interface TagText {
  tag: string;
  text: string;
}

interface TagUri {
  tag: string;
  uri: string;
}

interface Refusal {
  code: string;
  problem: string;
}

interface TaggedMember {
  key: string;
  member: string;
  rawTag: string;
  value: string;
  isString: boolean;
}

interface RegistrationRefusal {
  errorCode: string;
  member: string;
  description: string;
}

/**
 * The grammar of the two localized attributes, and the catalog sentences a
 * built-in OpenID Connect scope is drawn with.
 */
class LocalizedText {
  static readonly DESCRIPTION_KINDS = ['permission', 'scope', 'type'];

  static readonly METADATA_MEMBERS = ['client_name', 'logo_uri', 'policy_uri',
                                      'tos_uri'];

  static readonly URI_MEMBERS = ['logo_uri', 'policy_uri', 'tos_uri'];

  static readonly OIDC_SCOPES = ['openid', 'profile', 'email', 'address',
                                 'phone', 'offline_access'];

  static readonly CLIENT_NAME_MAX = 256;

  // The same shape permissionOperatorCodeProblem() refuses, so a paste of a
  // setting's description cannot put a code on a page.
  static readonly OPERATOR_CODE = /STS-[A-Z]+-[0-9]{4}/;

  static readonly DESCRIPTION = /^(\S+)\s+(\S+)\s+(\S+)\s+([\s\S]+)$/;

  static readonly METADATA = /^(\S+)\s+(\S+)\s+([\s\S]+)$/;

  static readonly TAGGED_MEMBER =
    /^(client_name|logo_uri|policy_uri|tos_uri)#(.+)$/;

  /**
   * Canonicalises a language tag, or '' when it is not one.
   *
   * @param tag - the tag as given
   * @returns the canonical tag, or ''
   */
  static canonicalTag(tag: unknown): string {
    log.debug("Entering LocalizedText.canonicalTag().");
    const text = String(tag == null ? '' : tag).trim();
    let out = '';
    if (text && text.length <= 64 && text !== '*') {
      try {
        out = Intl.getCanonicalLocales(text)[0] || '';
      } catch (e) {
        log.debug("Caught in LocalizedText.canonicalTag(): " +
                  ((e && e.message) || e));
        // Not a language tag: the caller skips it or refuses it.
        out = '';
      }
    }
    log.debug("Leaving LocalizedText.canonicalTag().");
    return out;
  }

  /**
   * The operator error code in a value, or '' when there is none.
   *
   * The matched code is not returned to a caller that builds a refusal
   * sentence: a 400 body that quoted it would send it.
   *
   * @param value - the attribute value or registration member
   * @returns whether one is present
   */
  static hasOperatorCode(value: unknown): boolean {
    log.debug("Entering LocalizedText.hasOperatorCode().");
    const found = LocalizedText.OPERATOR_CODE.test(
      String(value == null ? '' : value));
    log.debug("Leaving LocalizedText.hasOperatorCode(). " + found);
    return found;
  }

  /**
   * Says what is wrong with one absolute https URL, in the words the
   * untagged display URIs use.
   *
   * @param name - the member, for the sentence
   * @param value - the URL
   * @returns the problem, or ''
   */
  static httpsUriProblem(name: string, value: unknown): string {
    log.debug("Entering LocalizedText.httpsUriProblem(). " + name);
    const text = String(value == null ? '' : value);
    let problem = '';
    if (typeof value !== 'string' || !text || /\s/.test(text)) {
      problem = name + ' must be an absolute https URL with no spaces ' +
                '(OpenID Connect Registration section 2).';
    } else {
      try {
        const parsed = new URL(text);
        if (parsed.protocol !== 'https:' || !parsed.hostname) {
          problem = name + ' must be an https URL: the sign-in and ' +
                    'consent screens are served over https and draw it ' +
                    'there (OpenID Connect Registration section 2).';
        } else if (parsed.username || parsed.password) {
          problem = name + ' may not carry a user name or password.';
        }
      } catch (e) {
        log.debug("Caught in LocalizedText.httpsUriProblem(): " +
                  ((e && e.message) || e));
        // Not a URL at all.
        problem = name + ' must be an absolute https URL (OpenID Connect ' +
                  'Registration section 2).';
      }
    }
    log.debug("Leaving LocalizedText.httpsUriProblem().");
    return problem;
  }

  /**
   * Refuses one oauthLocalizedDescription value.
   *
   * @param value - the attribute value
   * @returns the code and the sentence, or null
   */
  static descriptionProblem(value: unknown): Refusal | null {
    log.debug("Entering LocalizedText.descriptionProblem().");
    const text = String(value == null ? '' : value);
    if (LocalizedText.hasOperatorCode(text)) {
      log.debug("Leaving LocalizedText.descriptionProblem(). A code.");
      return { code: 'STS-REG-0376', problem:
        'A translation may not contain an operator error code. The ' +
        'text is drawn on the consent screen, and a code is recorded ' +
        'rather than sent.' };
    }
    const match = LocalizedText.DESCRIPTION.exec(text);
    if (!match) {
      log.debug("Leaving LocalizedText.descriptionProblem(). Grammar.");
      return { code: 'STS-REG-0376', problem:
        'A translation is "kind key tag text": kind is permission, ' +
        'scope or type; key is the permission name, the scope token or ' +
        'the access type name; tag is a BCP 47 language tag; text is ' +
        'the rest and may not be empty.' };
    }
    const kind = match[1];
    const tag = match[3];
    const body = match[4].trim();
    if (LocalizedText.DESCRIPTION_KINDS.indexOf(kind) < 0) {
      log.debug("Leaving LocalizedText.descriptionProblem(). Kind.");
      return { code: 'STS-REG-0376', problem:
        '"' + kind + '" is not permission, scope or type.' };
    }
    if (!LocalizedText.canonicalTag(tag)) {
      log.debug("Leaving LocalizedText.descriptionProblem(). Tag.");
      return { code: 'STS-REG-0376', problem:
        '"' + tag + '" is not a language tag.' };
    }
    if (!body) {
      log.debug("Leaving LocalizedText.descriptionProblem(). Empty text.");
      return { code: 'STS-REG-0376', problem:
        'A translation\'s text may not be empty.' };
    }
    log.debug("Leaving LocalizedText.descriptionProblem().");
    return null;
  }

  /**
   * Reads one description value. A value that does not parse is null,
   * which is what a reader skips.
   *
   * @param value - the attribute value
   * @returns the kind, key, canonical tag and text, or null
   */
  static parseDescription(value: unknown): DescriptionParsed | null {
    log.debug("Entering LocalizedText.parseDescription().");
    const text = String(value == null ? '' : value);
    const match = LocalizedText.DESCRIPTION.exec(text);
    if (!match) {
      log.debug("Leaving LocalizedText.parseDescription(). Grammar.");
      return null;
    }
    const tag = LocalizedText.canonicalTag(match[3]);
    const body = match[4].trim();
    if (!tag || !body ||
        LocalizedText.DESCRIPTION_KINDS.indexOf(match[1]) < 0) {
      log.debug("Leaving LocalizedText.parseDescription(). Unusable.");
      return null;
    }
    log.debug("Leaving LocalizedText.parseDescription().");
    return { kind: match[1], key: match[2], tag: tag, text: body };
  }

  /**
   * The value as it is stored: the tag canonical, the text trimmed.
   *
   * @param value - a value descriptionProblem() accepted
   * @returns the stored spelling, or ''
   */
  static descriptionStored(value: unknown): string {
    log.debug("Entering LocalizedText.descriptionStored().");
    const parsed = LocalizedText.parseDescription(value);
    const stored = parsed
      ? parsed.kind + ' ' + parsed.key + ' ' + parsed.tag + ' ' + parsed.text
      : '';
    log.debug("Leaving LocalizedText.descriptionStored().");
    return stored;
  }

  /**
   * The identity two description values must not share: kind, key and tag.
   *
   * @param value - a stored or raw value
   * @returns the identity, or ''
   */
  static descriptionIdentity(value: unknown): string {
    log.debug("Entering LocalizedText.descriptionIdentity().");
    const parsed = LocalizedText.parseDescription(value);
    const id = parsed
      ? parsed.kind + '\n' + parsed.key + '\n' + parsed.tag : '';
    log.debug("Leaving LocalizedText.descriptionIdentity().");
    return id;
  }

  /**
   * The sentence for a second translation of the same kind, key and tag.
   *
   * @param parsed - the value already accepted
   * @returns the sentence
   */
  static duplicateDescriptionSentence(parsed: DescriptionParsed | null):
      string {
    log.debug("Entering LocalizedText.duplicateDescriptionSentence().");
    const kind = parsed ? parsed.kind : 'that';
    const key = parsed ? parsed.key : '';
    const tag = parsed ? parsed.tag : '';
    log.debug("Leaving LocalizedText.duplicateDescriptionSentence().");
    return 'This application already has a ' + kind + ' translation of "' +
           key + '" in ' + tag + '. Remove that value and add the new one.';
  }

  /**
   * The translations of one kind and key, skipping a value that does not
   * parse or that carries an operator error code.
   *
   * @param values - the attribute, one value or a list
   * @param kind - permission, scope or type
   * @param key - the permission name, scope token or type name
   * @returns `{ tag, text }` rows
   */
  static descriptionRows(values: unknown, kind: string, key: string):
      TagText[] {
    log.debug("Entering LocalizedText.descriptionRows().");
    const list = Array.isArray(values) ? values :
      (values == null || values === '' ? [] : [values]);
    const rows: TagText[] = [];
    list.forEach(function (one) {
      if (LocalizedText.hasOperatorCode(one)) {
        return;
      }
      const parsed = LocalizedText.parseDescription(one);
      if (!parsed || parsed.kind !== kind || parsed.key !== key) {
        return;
      }
      rows.push({ tag: parsed.tag, text: parsed.text });
    });
    log.debug("Leaving LocalizedText.descriptionRows(). " + rows.length);
    return rows;
  }

  /**
   * Refuses one oauthLocalizedClientMetadata value.
   *
   * @param value - the attribute value
   * @returns the code and the sentence, or null
   */
  static metadataProblem(value: unknown): Refusal | null {
    log.debug("Entering LocalizedText.metadataProblem().");
    const text = String(value == null ? '' : value);
    if (LocalizedText.hasOperatorCode(text)) {
      log.debug("Leaving LocalizedText.metadataProblem(). A code.");
      return { code: 'STS-REG-0377', problem:
        'Language-tagged client metadata may not contain an operator ' +
        'error code. A client name is drawn on the sign-in screen, and ' +
        'a code is recorded rather than sent.' };
    }
    const match = LocalizedText.METADATA.exec(text);
    if (!match) {
      log.debug("Leaving LocalizedText.metadataProblem(). Grammar.");
      return { code: 'STS-REG-0377', problem:
        'Language-tagged client metadata is "member tag value": ' +
        'member is client_name, logo_uri, policy_uri or tos_uri; tag ' +
        'is a BCP 47 language tag; value is the rest.' };
    }
    const member = match[1];
    const tag = match[2];
    if (LocalizedText.METADATA_MEMBERS.indexOf(member) < 0) {
      log.debug("Leaving LocalizedText.metadataProblem(). Member.");
      return { code: 'STS-REG-0377', problem:
        '"' + member + '" is not client_name, logo_uri, policy_uri or ' +
        'tos_uri.' };
    }
    if (!LocalizedText.canonicalTag(tag)) {
      log.debug("Leaving LocalizedText.metadataProblem(). Tag.");
      return { code: 'STS-REG-0377', problem:
        '"' + tag + '" is not a language tag.' };
    }
    const body = member === 'client_name' ? match[3].trim() : match[3].trim();
    if (member === 'client_name') {
      if (!body) {
        log.debug("Leaving LocalizedText.metadataProblem(). Empty name.");
        return { code: 'STS-REG-0377', problem:
          'A language-tagged client_name may not be empty.' };
      }
      if (body.length > LocalizedText.CLIENT_NAME_MAX) {
        log.debug("Leaving LocalizedText.metadataProblem(). Long name.");
        return { code: 'STS-REG-0377', problem:
          'A language-tagged client_name is at most ' +
          LocalizedText.CLIENT_NAME_MAX + ' characters.' };
      }
    } else {
      const uriProblem = LocalizedText.httpsUriProblem(member, body);
      if (uriProblem) {
        log.debug("Leaving LocalizedText.metadataProblem(). URI.");
        return { code: 'STS-REG-0377', problem: uriProblem };
      }
    }
    log.debug("Leaving LocalizedText.metadataProblem().");
    return null;
  }

  /**
   * Reads one client-metadata value.
   *
   * @param value - the attribute value
   * @returns the member, canonical tag and value, or null
   */
  static parseMetadata(value: unknown): MetadataParsed | null {
    log.debug("Entering LocalizedText.parseMetadata().");
    const text = String(value == null ? '' : value);
    const match = LocalizedText.METADATA.exec(text);
    if (!match || LocalizedText.METADATA_MEMBERS.indexOf(match[1]) < 0) {
      log.debug("Leaving LocalizedText.parseMetadata(). Grammar.");
      return null;
    }
    const tag = LocalizedText.canonicalTag(match[2]);
    const body = match[3].trim();
    if (!tag || !body) {
      log.debug("Leaving LocalizedText.parseMetadata(). Unusable.");
      return null;
    }
    if (match[1] === 'client_name') {
      if (body.length > LocalizedText.CLIENT_NAME_MAX) {
        log.debug("Leaving LocalizedText.parseMetadata(). Long name.");
        return null;
      }
    } else if (LocalizedText.httpsUriProblem(match[1], body)) {
      log.debug("Leaving LocalizedText.parseMetadata(). URI.");
      return null;
    }
    log.debug("Leaving LocalizedText.parseMetadata().");
    return { member: match[1], tag: tag, value: body };
  }

  /**
   * The value as it is stored.
   *
   * @param value - a value metadataProblem() accepted
   * @returns the stored spelling, or ''
   */
  static metadataStored(value: unknown): string {
    log.debug("Entering LocalizedText.metadataStored().");
    const parsed = LocalizedText.parseMetadata(value);
    const stored = parsed
      ? parsed.member + ' ' + parsed.tag + ' ' + parsed.value : '';
    log.debug("Leaving LocalizedText.metadataStored().");
    return stored;
  }

  /**
   * The identity two metadata values must not share: member and tag.
   *
   * @param value - a stored or raw value
   * @returns the identity, or ''
   */
  static metadataIdentity(value: unknown): string {
    log.debug("Entering LocalizedText.metadataIdentity().");
    const parsed = LocalizedText.parseMetadata(value);
    const id = parsed ? parsed.member + '\n' + parsed.tag : '';
    log.debug("Leaving LocalizedText.metadataIdentity().");
    return id;
  }

  /**
   * The sentence for a second value of the same member and tag.
   *
   * @param parsed - the value already accepted
   * @returns the sentence
   */
  static duplicateMetadataSentence(parsed: MetadataParsed | null): string {
    log.debug("Entering LocalizedText.duplicateMetadataSentence().");
    const member = parsed ? parsed.member : 'that member';
    const tag = parsed ? parsed.tag : '';
    log.debug("Leaving LocalizedText.duplicateMetadataSentence().");
    return 'This application already has ' + member + ' in ' + tag +
           '. Remove that value and add the new one.';
  }

  /**
   * The four lists a screen picks from, omitting a value that does not
   * parse, is not https, or carries an operator error code.
   *
   * @param values - the attribute
   * @returns names, logos, policies and terms
   */
  static metadataLists(values: unknown): {
      names: TagText[]; logos: TagUri[]; policies: TagUri[];
      terms: TagUri[]; } {
    log.debug("Entering LocalizedText.metadataLists().");
    const list = Array.isArray(values) ? values :
      (values == null || values === '' ? [] : [values]);
    const names: TagText[] = [];
    const logos: TagUri[] = [];
    const policies: TagUri[] = [];
    const terms: TagUri[] = [];
    list.forEach(function (one) {
      if (LocalizedText.hasOperatorCode(one)) {
        return;
      }
      const parsed = LocalizedText.parseMetadata(one);
      if (!parsed) {
        return;
      }
      switch (parsed.member) {
        case 'client_name':
          names.push({ tag: parsed.tag, text: parsed.value });
          break;
        case 'logo_uri':
          logos.push({ tag: parsed.tag, uri: parsed.value });
          break;
        case 'policy_uri':
          policies.push({ tag: parsed.tag, uri: parsed.value });
          break;
        case 'tos_uri':
          terms.push({ tag: parsed.tag, uri: parsed.value });
          break;
      }
    });
    log.debug("Leaving LocalizedText.metadataLists().");
    return { names: names, logos: logos, policies: policies, terms: terms };
  }

  /**
   * The language-tagged members of a registration document.
   *
   * @param document - the registration
   * @returns each `member#tag` key
   */
  static taggedMembers(document: unknown): TaggedMember[] {
    log.debug("Entering LocalizedText.taggedMembers().");
    const out: TaggedMember[] = [];
    if (!document || typeof document !== 'object' ||
        Array.isArray(document)) {
      log.debug("Leaving LocalizedText.taggedMembers(). Not a document.");
      return out;
    }
    Object.keys(document as Record<string, unknown>).forEach(function (key) {
      const match = LocalizedText.TAGGED_MEMBER.exec(key);
      if (!match) {
        return;
      }
      const raw = (document as Record<string, unknown>)[key];
      out.push({ key: key, member: match[1], rawTag: match[2],
                 value: typeof raw === 'string' ? raw : '',
                 isString: typeof raw === 'string' });
    });
    log.debug("Leaving LocalizedText.taggedMembers(). " + out.length);
    return out;
  }

  /**
   * Refuses a registration's language-tagged client metadata.
   *
   * @param document - the registration document
   * @returns the code, the member key and the sentence, or null
   */
  static registrationProblem(document: unknown): RegistrationRefusal | null {
    log.debug("Entering LocalizedText.registrationProblem().");
    const rows = LocalizedText.taggedMembers(document);
    const seen: Record<string, boolean> = {};
    let refusal: RegistrationRefusal | null = null;
    rows.forEach(function (row) {
      if (refusal) {
        return;
      }
      if (LocalizedText.hasOperatorCode(row.key) ||
          LocalizedText.hasOperatorCode(row.value)) {
        refusal = { errorCode: 'STS-REG-0377', member: row.member,
          description: 'Language-tagged client metadata may not contain ' +
            'an operator error code. A client name is drawn on the ' +
            'sign-in screen, and a code is recorded rather than sent.' };
        return;
      }
      if (!row.isString) {
        refusal = { errorCode: 'STS-REG-0377', member: row.key,
          description: row.key + ' must be a string.' };
        return;
      }
      const tag = LocalizedText.canonicalTag(row.rawTag);
      if (!tag) {
        refusal = { errorCode: 'STS-REG-0377', member: row.key,
          description: '"' + row.rawTag + '" is not a language tag.' };
        return;
      }
      const problem = LocalizedText.metadataProblem(
        row.member + ' ' + tag + ' ' + row.value);
      if (problem) {
        refusal = { errorCode: problem.code, member: row.key,
                    description: problem.problem };
        return;
      }
      const id = row.member + '\n' + tag;
      if (seen[id]) {
        refusal = { errorCode: 'STS-REG-0377', member: row.key,
          description: 'This registration already has ' + row.member +
            ' in ' + tag + '.' };
        return;
      }
      seen[id] = true;
    });
    log.debug("Leaving LocalizedText.registrationProblem().");
    return refusal;
  }

  /**
   * The attribute values a registration's tagged members are stored as.
   * A member that does not parse is left out; the registration door has
   * already refused it.
   *
   * @param document - the registration document
   * @returns `member tag value` strings
   */
  static registrationValues(document: unknown): string[] {
    log.debug("Entering LocalizedText.registrationValues().");
    const out: string[] = [];
    LocalizedText.taggedMembers(document).forEach(function (row) {
      if (!row.isString) {
        return;
      }
      const tag = LocalizedText.canonicalTag(row.rawTag);
      if (!tag) {
        return;
      }
      const stored = LocalizedText.metadataStored(
        row.member + ' ' + tag + ' ' + row.value);
      if (stored) {
        out.push(stored);
      }
    });
    log.debug("Leaving LocalizedText.registrationValues(). " + out.length);
    return out;
  }

  /**
   * One list of translations. An administrator's tag wins over the same
   * catalog tag; a catalog tag nobody overrode is kept.
   *
   * @param admin - the application's rows
   * @param catalog - the consent catalog's rows
   * @returns the merged rows
   */
  static merge(admin: TagText[] | null, catalog: TagText[] | null):
      TagText[] {
    log.debug("Entering LocalizedText.merge().");
    const out: TagText[] = [];
    const seen: Record<string, boolean> = {};
    (admin || []).forEach(function (row) {
      if (!row || !row.tag || seen[row.tag]) {
        return;
      }
      seen[row.tag] = true;
      out.push({ tag: row.tag, text: row.text });
    });
    (catalog || []).forEach(function (row) {
      if (!row || !row.tag || seen[row.tag]) {
        return;
      }
      seen[row.tag] = true;
      out.push({ tag: row.tag, text: row.text });
    });
    log.debug("Leaving LocalizedText.merge(). " + out.length);
    return out;
  }

  /**
   * The consent catalog's sentence for one of the six OpenID Connect
   * scopes, in every catalog that has it. The portal and GNAP do not load
   * the consent namespace, so the server copies the sentences onto the view.
   *
   * @param scope - the scope token
   * @returns `{ tag, text }` rows
   */
  static oidcCatalogRows(scope: string): TagText[] {
    log.debug("Entering LocalizedText.oidcCatalogRows().");
    const name = String(scope || '');
    const rows: TagText[] = [];
    if (LocalizedText.OIDC_SCOPES.indexOf(name) < 0) {
      log.debug("Leaving LocalizedText.oidcCatalogRows(). Not built in.");
      return rows;
    }
    // Lazy: i18n loads the catalogs and does not require applications.js.
    const i18n = require('./i18n');
    const key = 'scope.oidc.' + name;
    i18n.catalogs().forEach(function (info: { tag: string }) {
      const text = i18n.messagesOf('consent', info.tag)[key];
      if (typeof text === 'string' && text) {
        rows.push({ tag: info.tag, text: text });
      }
    });
    log.debug("Leaving LocalizedText.oidcCatalogRows(). " + rows.length);
    return rows;
  }
}

export = LocalizedText;
