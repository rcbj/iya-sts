// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_card.ts
//
// ---------------------------------------------------------------------------
// AN A2A 1.0 AGENT CARD (#3721): what one may hold, the bytes that are
// signed, a signature over them, and the check of one.
//
// A LIBRARY (rule 3): no route, no store, and no question about who asks.
// `a2a/a2a_service.ts` publishes cards and `a2a/agent_cards.ts` keeps them.
//
// `MESSAGES` is A2A 1.0's `a2a.proto`, as far as a card reaches. One table
// answers both questions about a member, because the specification does:
// whether it may be absent, and whether a default value is signed (section
// 8.4.1). A REQUIRED member always is, an `optional` one is when it is
// there, and any other one is left out while it holds its default.
//
// A CARD THIS REALM KEEPS HOLDS NO MEMBER THE TABLE DOES NOT NAME: a reader
// built on the proto drops one, and would then compute other bytes than
// were signed. A card from elsewhere is checked with its unknown members in
// place, so one that was added after it was signed fails.
//
// `jku` IS NEVER FOLLOWED. A header names where its own key is, so a
// signature it leads to proves nothing about who made the card. The caller
// passes the keys of an issuer it already trusts.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');
import A2aProperties = require('./properties');

type Json = any;

// How one member of a message is written and what its absence means.
interface Field {
  // A message's name, or `text`, `url`, `flag` or `struct`.
  type: string;
  // REQUIRED in the proto.
  required?: boolean;
  // `optional` in the proto: signed whenever it is there.
  explicit?: boolean;
  many?: 'list' | 'map';
}

interface Checked {
  ok: boolean;
  errors: string[];
}

const { log } = helpers;

const text = (more: Partial<Field> = {}): Field =>
  Object.assign({ type: 'text' }, more);
const REQUIRED = { required: true };
const FLOW = { type: 'text', required: true, many: 'map' as const };

const MESSAGES: Record<string, Record<string, Field>> = {
  AgentCard: {
    name: text(REQUIRED),
    description: text(REQUIRED),
    supportedInterfaces: { type: 'AgentInterface', required: true,
                           many: 'list' },
    provider: { type: 'AgentProvider' },
    version: text(REQUIRED),
    documentationUrl: { type: 'url', explicit: true },
    capabilities: { type: 'AgentCapabilities', required: true },
    securitySchemes: { type: 'SecurityScheme', many: 'map' },
    securityRequirements: { type: 'SecurityRequirement', many: 'list' },
    defaultInputModes: text({ required: true, many: 'list' }),
    defaultOutputModes: text({ required: true, many: 'list' }),
    skills: { type: 'AgentSkill', required: true, many: 'list' },
    signatures: { type: 'AgentCardSignature', many: 'list' },
    iconUrl: { type: 'url', explicit: true }
  },
  AgentInterface: {
    url: { type: 'url', required: true },
    protocolBinding: text(REQUIRED),
    tenant: text(),
    protocolVersion: text(REQUIRED)
  },
  AgentProvider: { url: { type: 'url', required: true },
                   organization: text(REQUIRED) },
  AgentCapabilities: {
    streaming: { type: 'flag', explicit: true },
    pushNotifications: { type: 'flag', explicit: true },
    extensions: { type: 'AgentExtension', many: 'list' },
    extendedAgentCard: { type: 'flag', explicit: true }
  },
  AgentExtension: { uri: text(), description: text(),
                    required: { type: 'flag' }, params: { type: 'struct' } },
  AgentSkill: {
    id: text(REQUIRED),
    name: text(REQUIRED),
    description: text(REQUIRED),
    tags: text({ required: true, many: 'list' }),
    examples: text({ many: 'list' }),
    inputModes: text({ many: 'list' }),
    outputModes: text({ many: 'list' }),
    securityRequirements: { type: 'SecurityRequirement', many: 'list' }
  },
  AgentCardSignature: { protected: text(REQUIRED), signature: text(REQUIRED),
                        header: { type: 'struct' } },
  SecurityRequirement: { schemes: { type: 'StringList', many: 'map' } },
  StringList: { list: text({ many: 'list' }) },
  SecurityScheme: {
    apiKeySecurityScheme: { type: 'APIKeySecurityScheme' },
    httpAuthSecurityScheme: { type: 'HTTPAuthSecurityScheme' },
    oauth2SecurityScheme: { type: 'OAuth2SecurityScheme' },
    openIdConnectSecurityScheme: { type: 'OpenIdConnectSecurityScheme' },
    mtlsSecurityScheme: { type: 'MutualTlsSecurityScheme' }
  },
  APIKeySecurityScheme: { description: text(), location: text(REQUIRED),
                          name: text(REQUIRED) },
  HTTPAuthSecurityScheme: { description: text(), scheme: text(REQUIRED),
                            bearerFormat: text() },
  OAuth2SecurityScheme: { description: text(),
                          flows: { type: 'OAuthFlows', required: true },
                          oauth2MetadataUrl: { type: 'url' } },
  OpenIdConnectSecurityScheme: { description: text(),
    openIdConnectUrl: { type: 'url', required: true } },
  MutualTlsSecurityScheme: { description: text() },
  OAuthFlows: {
    authorizationCode: { type: 'AuthorizationCodeOAuthFlow' },
    clientCredentials: { type: 'ClientCredentialsOAuthFlow' },
    implicit: { type: 'ImplicitOAuthFlow' },
    password: { type: 'PasswordOAuthFlow' },
    deviceCode: { type: 'DeviceCodeOAuthFlow' }
  },
  AuthorizationCodeOAuthFlow: {
    authorizationUrl: { type: 'url', required: true },
    tokenUrl: { type: 'url', required: true },
    refreshUrl: { type: 'url' }, scopes: FLOW,
    pkceRequired: { type: 'flag' }
  },
  ClientCredentialsOAuthFlow: { tokenUrl: { type: 'url', required: true },
    refreshUrl: { type: 'url' }, scopes: FLOW },
  ImplicitOAuthFlow: { authorizationUrl: { type: 'url' },
    refreshUrl: { type: 'url' }, scopes: text({ many: 'map' }) },
  PasswordOAuthFlow: { tokenUrl: { type: 'url' },
    refreshUrl: { type: 'url' }, scopes: text({ many: 'map' }) },
  DeviceCodeOAuthFlow: {
    deviceAuthorizationUrl: { type: 'url', required: true },
    tokenUrl: { type: 'url', required: true },
    refreshUrl: { type: 'url' }, scopes: FLOW
  }
};

// A `oneof` is written as exactly one of its members.
const ONE_OF = ['SecurityScheme', 'OAuthFlows'];
// Names an object of this language already has.
const RESERVED = ['__proto__', 'constructor', 'prototype'];
const LOOPBACK = /^(localhost|127(\.\d+){3}|\[::1\])$/;

/**
 * An A2A 1.0 Agent Card: its check, its canonical form and its signatures.
 */
class AgentCard {
  // Whether a value is a JSON object. No Entering/Leaving pair: asked of
  // every member of every card.
  private static plain(value: unknown): boolean {
    return !!value && typeof value === 'object' && !Array.isArray(value);
  }

  // What is wrong with one text, or ''. No Entering/Leaving pair, as above.
  private static textProblem(value: unknown, type: string): string {
    if (typeof value !== 'string') {
      return 'is a text';
    }
    if (value.length > A2aProperties.TEXT_MAX) {
      return 'has at most ' + A2aProperties.TEXT_MAX + ' characters';
    }
    // Half of a surrogate pair has no UTF-8 form, so it cannot be signed.
    if (Buffer.from(value, 'utf8').toString('utf8') !== value) {
      return 'is well-formed Unicode';
    }
    if (type !== 'url') {
      return '';
    }
    let url: URL;
    try {
      url = new URL(value);
    } catch (e) {
      log.debug("Caught in AgentCard.textProblem(): " +
        ((e && (e as Error).message) || e));
      return 'is an absolute URL';
    }
    // Section 7.1: TLS, but for an agent on this very machine.
    return url.protocol === 'https:' || (url.protocol === 'http:' &&
      LOOPBACK.test(url.hostname)) ? (url.username || url.password
        ? 'carries no user name or password' : '') : 'is an https URL';
  }

  // What is wrong with an extension's own JSON. No Entering/Leaving pair.
  private static structProblem(value: unknown, depth: number): string {
    if (depth > A2aProperties.DEPTH_MAX) {
      return 'nests at most ' + A2aProperties.DEPTH_MAX + ' deep';
    }
    if (typeof value === 'string') {
      return AgentCard.textProblem(value, 'text');
    }
    if (value && typeof value === 'object') {
      const found = Object.keys(value).map(function (key: string): string {
        return RESERVED.indexOf(key) >= 0 ? 'has no member named ' + key
          : AgentCard.structProblem((value as Json)[key], depth + 1);
      }).filter(Boolean);
      return found[0] || '';
    }
    return typeof value === 'number' && !Number.isFinite(value)
      ? 'holds finite numbers' : '';
  }

  // Judges one value of one field's type. No Entering/Leaving pair.
  private static judgeOne(value: unknown, type: string, at: string,
      errors: string[]): void {
    let problem = '';
    if (MESSAGES[type]) {
      AgentCard.judge(value, type, at, errors);
    } else if (type === 'flag') {
      problem = typeof value === 'boolean' ? '' : 'is true or false';
    } else if (type === 'struct') {
      problem = AgentCard.plain(value) ? AgentCard.structProblem(value, 0)
        : 'is a JSON object';
    } else {
      problem = AgentCard.textProblem(value, type);
    }
    if (problem) {
      errors.push(at + ' ' + problem + '.');
    }
  }

  // Judges the members of one list or map. No Entering/Leaving pair.
  private static judgeMany(value: unknown, field: Field, at: string,
      errors: string[]): void {
    const list = field.many === 'list';
    if (list ? !Array.isArray(value) : !AgentCard.plain(value)) {
      errors.push(at + (list ? ' is a list.' : ' is a JSON object.'));
      return;
    }
    const keys = Object.keys(value as Json);
    if (keys.length > A2aProperties.LIST_MAX) {
      errors.push(at + ' has at most ' + A2aProperties.LIST_MAX +
                  ' members.');
      return;
    }
    keys.forEach(function (key: string): void {
      if (!list && (!key || RESERVED.indexOf(key) >= 0 ||
          AgentCard.textProblem(key, 'text'))) {
        errors.push(at + ' has a member with a name that is not usable.');
        return;
      }
      AgentCard.judgeOne((value as Json)[key], field.type,
        at + (list ? '[' + key + ']' : '.' + key), errors);
    });
  }

  // Judges one message. No Entering/Leaving pair: it calls itself for every
  // message of a card.
  private static judge(value: unknown, message: string, at: string,
      errors: string[]): void {
    const fields = MESSAGES[message];
    if (!AgentCard.plain(value)) {
      errors.push((at || 'The Agent Card') + ' is a JSON object.');
      return;
    }
    const row = value as Json;
    const under = at ? at + '.' : '';
    Object.keys(row).forEach(function (name: string): void {
      if (!Object.prototype.hasOwnProperty.call(fields, name)) {
        errors.push(under + name.slice(0, 64) + ' is not a member of ' +
                    'A2A 1.0\'s ' + message + '.');
      }
    });
    if (ONE_OF.indexOf(message) >= 0 && Object.keys(row).length !== 1) {
      errors.push(at + ' has exactly one of ' +
                  Object.keys(fields).join(', ') + '.');
    }
    Object.keys(fields).forEach(function (name: string): void {
      const field = fields[name];
      const own = Object.prototype.hasOwnProperty.call(row, name);
      if (!own) {
        if (field.required) {
          errors.push(under + name + ' is required.');
        }
      } else if (field.many) {
        AgentCard.judgeMany(row[name], field, under + name, errors);
      } else {
        AgentCard.judgeOne(row[name], field.type, under + name, errors);
      }
    });
  }

  // What the messages alone do not say. A name is unique, a requirement
  // names a scheme the card declares, and a caller has somewhere to go.
  private static meaning(card: Json): string[] {
    log.debug("Entering AgentCard.meaning().");
    const errors: string[] = [];
    if (!card.name.trim()) {
      errors.push('name is not empty.');
    }
    if (!card.supportedInterfaces.length) {
      errors.push('supportedInterfaces names at least one interface.');
    }
    const ids = card.skills.map((one: Json) => one.id);
    if (ids.some((id: string, i: number) => !id || ids.indexOf(id) !== i)) {
      errors.push('Every skill has an id of its own.');
    }
    const declared = Object.keys(card.securitySchemes || {});
    [{ at: 'securityRequirements', of: card.securityRequirements }]
      .concat(card.skills.map((one: Json, i: number) => ({
        at: 'skills[' + i + '].securityRequirements',
        of: one.securityRequirements }))).forEach(function (one: Json): void {
        (one.of || []).forEach(function (needs: Json): void {
          Object.keys(needs.schemes || {}).forEach(function (name): void {
            if (declared.indexOf(name) < 0) {
              errors.push(one.at + ' names ' + name.slice(0, 64) +
                          ', which securitySchemes does not declare.');
            }
          });
        });
      });
    log.debug("Leaving AgentCard.meaning(). " + errors.length);
    return errors;
  }

  /**
   * Whether a value is an Agent Card of A2A 1.0 this realm can sign.
   *
   * @param card - the parsed JSON
   * @returns `ok`, and a sentence for each thing that is wrong
   */
  static check(card: unknown): Checked {
    log.debug("Entering AgentCard.check().");
    const errors: string[] = [];
    AgentCard.judge(card, 'AgentCard', '', errors);
    if (!errors.length) {
      errors.push(...AgentCard.meaning(card));
    }
    if (!errors.length && Buffer.byteLength(AgentCard.canonical(card)) >
        A2aProperties.CARD_MAX_BYTES) {
      errors.push('An Agent Card has at most ' +
                  A2aProperties.CARD_MAX_BYTES + ' bytes.');
    }
    log.debug("Leaving AgentCard.check(). " + errors.length);
    return { ok: !errors.length, errors: errors.slice(0, 20) };
  }

  // One message without what is not signed. No Entering/Leaving pair: it
  // calls itself for every message of a card.
  private static without(value: Json, message: string): Json {
    const fields = MESSAGES[message];
    if (!AgentCard.plain(value) || !fields) {
      return value;
    }
    const out: Json = {};
    Object.keys(value).forEach(function (name: string): void {
      const field = Object.prototype.hasOwnProperty.call(fields, name)
        ? fields[name] : null;
      const held = value[name];
      if (!field) {
        out[name] = held;
        return;
      }
      const kept = field.many === 'list' && Array.isArray(held)
        ? held.map((one: Json) => AgentCard.without(one, field.type))
        : (field.many === 'map' && AgentCard.plain(held)
          ? Object.keys(held).reduce(function (map: Json, key: string) {
            map[key] = AgentCard.without(held[key], field.type);
            return map;
          }, {}) : AgentCard.without(held, field.type));
      const bare = field.many === 'list' ? Array.isArray(kept) && !kept.length
        : (field.many === 'map' ? AgentCard.plain(kept) &&
            !Object.keys(kept).length : kept === '' || kept === false);
      if (kept === null || kept === undefined ||
          (bare && !field.required && !field.explicit)) {
        return;
      }
      out[name] = kept;
    });
    return out;
  }

  /**
   * The card without what section 8.4.1 leaves out of a signature: its
   * signatures, and each member that holds its default.
   *
   * @param card - the card
   * @returns a copy
   */
  static signed(card: Json): Json {
    log.debug("Entering AgentCard.signed().");
    const out = AgentCard.without(card, 'AgentCard');
    delete out.signatures;
    log.debug("Leaving AgentCard.signed().");
    return out;
  }

  /**
   * The canonical JSON (RFC 8785) a signature over a card is over.
   *
   * @param card - the card
   * @returns the text
   */
  static canonical(card: Json): string {
    log.debug("Entering AgentCard.canonical().");
    log.debug("Leaving AgentCard.canonical().");
    return stsCrypto.jcsCanonicalJson(AgentCard.signed(card));
  }

  /**
   * Signs a card.
   *
   * @param card - the card
   * @param signer - the algorithm (`ES256` or `ML-DSA-65`), key and `kid`
   * @param jku - where the key set is published
   * @returns a promise of an `AgentCardSignature`
   */
  static async sign(card: Json, signer: { alg: string, key: Json,
      kid: string }, jku: string): Promise<Json> {
    log.debug("Entering AgentCard.sign(). " + signer.alg);
    const header = Buffer.from(JSON.stringify({ alg: signer.alg,
      typ: 'JOSE', kid: signer.kid, jku: jku }), 'utf8')
      .toString('base64url');
    const input = header + '.' + Buffer.from(AgentCard.canonical(card),
      'utf8').toString('base64url');
    const signature = await stsCrypto.signOctetsAs(signer.alg, signer.key,
      Buffer.from(input, 'ascii'));
    log.debug("Leaving AgentCard.sign().");
    return { protected: header, signature: signature.toString('base64url') };
  }

  /**
   * The first signature of a card one of these keys verifies.
   *
   * @param card - the card, from anywhere
   * @param keys - `{ kid, jwk, key }` rows of an issuer the caller trusts
   * @returns a promise of `{ alg, kid }`, or null when none does
   */
  static async verify(card: Json, keys: Json[]):
      Promise<{ alg: string, kid: string } | null> {
    log.debug("Entering AgentCard.verify().");
    const signatures = AgentCard.plain(card) &&
      Array.isArray(card.signatures) ? card.signatures
        .slice(0, A2aProperties.SIGNATURES_MAX) : [];
    let payload = '';
    try {
      payload = Buffer.from(AgentCard.canonical(card), 'utf8')
        .toString('base64url');
    } catch (e) {
      log.debug("Caught in AgentCard.verify(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentCard.verify(). No canonical form.");
      return null;
    }
    for (const one of signatures) {
      const said = AgentCard.plain(one) && typeof one.protected === 'string'
        ? helpers.jsonFromB64u(one.protected) || {} : {};
      // The header is a JWS header, so `crit` binds whoever reads it, and
      // this reads no extension of one.
      const fits = typeof said.kid === 'string' && said.crit === undefined &&
        typeof one.signature === 'string' &&
        stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(said.alg) >= 0
        ? keys.filter((key: Json) => key.kid === said.kid &&
          (!key.jwk || (key.jwk.use !== 'enc' &&
            (!key.jwk.alg || key.jwk.alg === said.alg)))) : [];
      for (const key of fits) {
        try {
          await stsCrypto.verifyCompactJwsAsync(one.protected + '.' +
            payload + '.' + one.signature, key.key,
          { algorithms: [said.alg] });
          log.debug("Leaving AgentCard.verify(). " + said.kid);
          return { alg: said.alg, kid: said.kid };
        } catch (e) {
          // Another signature or another key may be the good one.
          log.debug("Caught in AgentCard.verify(): " +
            ((e && (e as Error).message) || e));
        }
      }
    }
    log.debug("Leaving AgentCard.verify(). None.");
    return null;
  }
}

export = AgentCard;
