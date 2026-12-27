// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: response_models.ts
//
// ---------------------------------------------------------------------------
// EVERY RESPONSE OF AN API THIS SERVICE PUBLISHES A DOCUMENT FOR IS HELD TO
// THAT DOCUMENT (#1353, rcbj's decision, 2026-11-05).
//
// `/admin-api`, `/account-api`, `/authn-api` and `/report-api` each publish an
// OpenAPI document, and each model in it is closed. This module checks the
// answer about to leave against the model its operation declares for its
// status. **There is no setting for the shape**: it runs in every mode, on
// every request (the one setting this module reads is the credential check's,
// below).
//
// **ONE DOOR, NOT ONE CALL PER SENDER.** These APIs answer through several
// hundred call sites (`sendJson()`, `AccountApi.json()`, `reportJson()`, a
// handler's own `res.status(200).send()`), and a gate refuses before any of
// them. A check at each is a check somebody forgets. Each API calls `install()`
// first in its `registerRoutes()`, which wraps `res.send` for its prefix, so a
// refusal from the gate meets the same check as a handler's answer.
//
// **WHAT A VIOLATION DOES: THE ANSWER IS NOT SENT.** The caller gets a 500
// `server_error` saying nothing of the shape, and the operator gets
// `STS-API-0139`, naming the operation, the status and where in the body it
// failed, once per distinct failure (a failure on a busy path must not become
// one line per request). Log lines carry key names and schema keywords, never
// a value: these bodies hold tokens, keys and personal data, which is why this
// validator is not `verbose`.
//
// **THE THREE THINGS IT DOES NOT CHECK.** `res.end()` and a piped stream have no
// `res.send` to pass through; `tests/openapi_response_models.js` holds that none
// of these APIs answers JSON that way, and the one stream there is, a finished
// report job's file (`report/report_api.ts`), is bytes under a declared type. An unrouted path answers Express's own
// `Cannot GET /path`, which `tests/protocol/sts_metadata.js` depends on and
// which does not use `res.send`. And a request a cell relays is checked by the
// cell that answers it.
//
// **THE VALIDATORS ARE COMPILED ON FIRST USE AND SHARE ONE COPY OF THE
// COMPONENTS** (`mgmt-api/CLAUDE.md`, #365 and #617): compiling every model at
// start, or wrapping each in its own copy, costs every process for operations
// it mostly never reaches.
//
// **A COMPILE THAT FAILS IS CONTAINED TO THE MODEL THAT FAILED (2026-11-12).**
// The ajv instance that threw is discarded, so nothing half-built inside it —
// its schema cache, the root it was compiling, the scope names it had
// reserved — is reachable from any later compile; every validator already
// compiled is a closure of its own and keeps working. The failure is
// REMEMBERED for that one model for `RETRY_MS`, and its answers are refused
// from the memory, because a compile that failed once usually fails again and
// a fresh compile on every request would make each of them expensive; after
// that, one request tries again, so a cause that has gone (a transient one, or
// a process that was repaired) costs one window and not the process's life.
// The check is the time at the read, not a timer (`cluster/CLAUDE.md`).
//
// **AND A REFUSAL ASKS WHETHER THE PROCESS IS POLLUTED** (`STS-API-0146`). On
// 2026-11-12 one write gave `Object.prototype` an enumerable `rules`
// (`xacml/xacml_editor.ts`, `nodeAt()`), and every answer of every operation
// was then refused for a member nobody had sent, because ajv reads an
// object's members with `for…in`; the compile of a new model recursed without
// end through the same member. The cause was invisible from these lines. Now
// the first refusal that sees an inherited enumerable member on a plain object
// or an array says so, by name, once: it costs a `for…in` over an empty object
// on the refusal path only.
//
// **A FREE-FORM VALUE IS STILL READ FOR CREDENTIALS (#2670, rcbj's decisions
// of 2026-12-12 on #1367).** A `x-free-form` model accepts any JSON, because
// its shape is a partner's or another specification's; so a private key or a
// secret relayed inside one passed the closed-model rule untouched. Checking
// for that needs no knowledge of the shape, only of the member names a
// credential travels under, so `x-free-form` is an ajv KEYWORD here: compiled
// once with the model, run where ajv reaches the value, and the only walk of
// a free-form value there is. What it looks for, and why each name is on the
// list, is argued at `CREDENTIAL_NAMES` and `JWK_PRIVATE` below.
//
//   * **A CREDENTIAL FOUND IS REFUSED BY DEFAULT**, as a closed-model failure
//     is: 500 `server_error` to the caller, `STS-API-0149` to the operator,
//     naming the operation, the place and the member's name, never its value.
//     `security.freeFormCredentials` = `log` sends the answer instead and
//     still logs and marks it. **That setting is the one this module reads**;
//     the shape check above has none.
//   * **A FREE-FORM VALUE BEYOND THE BOUNDS IS LOGGED AND SENT**
//     (`STS-API-0150`): deeper than `MAX_DEPTH` or larger than `MAX_NODES`.
//     A bound says something odd arrived; it does not say it is wrong.
//   * **WHAT IT KEEPS IS PER PROCESS AND BOUNDED**: the same `logged` set as
//     every other line here, and the findings of the answer being checked,
//     which `problemOf()` takes before it returns. The check is synchronous,
//     so no other answer's findings can be in that list.
//
// **AND A FREE-FORM VALUE IS HELD TO ITS SPECIFICATION'S OWN SCHEMA, AND A
// MISMATCH IS LOGGED, NEVER REFUSED (#2672, rcbj's decision of 2026-12-12 on
// #1367).** These are partners' and other specifications' documents, and a
// partner's odd value must not turn an operator's page into a 500. Two
// schemas, the only two worth pinning (DID Core, SET claims and FIDO MDS3
// have none: the credential check is what guards them):
//
//   * **A PIECE OF AN OPENAPI DOCUMENT** (a place marked `x-free-form-kind:
//     openapi`) against the OpenAPI 3.1 meta-schema, pinned as a copy in
//     `specification_schemas/` (`OPENAPI_META`).
//   * **EVERY JWK** — an object whose `kty` is a string, anywhere in a
//     free-form value: a device's key, a JWK Set's keys, a federation
//     statement's `jwks` — against an RFC 7517 public-key schema per key
//     type (`JWK_PUBLIC`).
//
// A mismatch is `STS-API-0151`, logged once per operation, status and
// place (not per answer, and not per way of failing), and the answer is
// sent unchanged. The two validators are compiled on first use in an ajv of
// their own (JSON Schema 2020-12, which the meta-schema is written in), so a
// process that never relays such a value never compiles them.
//
// A LIBRARY (rule 3): it registers no route of its own, and requires
// `helpers`, `error_codes` and `config`, all already loaded by anything that
// installs it.
// ---------------------------------------------------------------------------

import AjvModule = require('ajv');
import Ajv2020Module = require('ajv/dist/2020');
import addFormatsModule = require('ajv-formats');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import config = require('./config');
import HttpStatus = require('./http_status');
import ResponseHandler = require('./response_handler');

type Json = any;

// `any` for the type checker (#50): CommonJS modules whose declared types are
// ES default exports, as `mgmt-api/admin_api.ts` says of the same two.
const Ajv: any = AjvModule;
const Ajv2020: any = Ajv2020Module;
const addFormats: any = addFormatsModule;

const CODE = 'STS-API-0139';

const POLLUTED = 'STS-API-0146';

const CREDENTIAL = 'STS-API-0149';

const BOUNDS = 'STS-API-0150';

const SPECIFICATION = 'STS-API-0151';

// THE OPENAPI 3.1 META-SCHEMA, as https://spec.openapis.org/oas/3.1/schema/
// 2025-09-15 publishes it (the latest iteration of the 3.1 schema; the
// OpenAPI Initiative's, Apache-2.0, declared in REUSE.toml and LICENSE.md),
// copied byte for byte. It is the schema of 3.1 documents WITHOUT Schema
// Object validation: a schema inside the document is only an object or a
// boolean to it. A newer iteration is a new file and a changed line here.
const OPENAPI_META: Json =
  require('./specification_schemas/openapi-3.1-schema-2025-09-15.json');

// The members an OpenAPI document has at its root (OpenAPI 3.1.1 section
// 4.8.1). A free-form place named one of these holds that member's value.
const OPENAPI_ROOT = ['openapi', 'info', 'jsonSchemaDialect', 'servers',
  'paths', 'webhooks', 'components', 'security', 'tags', 'externalDocs'];

// A base64url string with no padding (RFC 7515 section 2), which is how RFC
// 7518 writes every key parameter.
const B64U = { type: 'string', pattern: '^[A-Za-z0-9_-]+$' };

// AN RFC 7517 PUBLIC KEY, PER `kty`. The members RFC 7517 section 4 gives
// every key, typed; then each key type's required public parameters: RSA's
// `n` and `e` (RFC 7518 section 6.3.1), EC's `crv`, `x` and `y` on the
// curves JOSE registers (RFC 7518 section 6.2.1, and secp256k1 by RFC 8812),
// OKP's `crv` and `x` (RFC 8037 section 2), and AKP's `alg` and `pub` (RFC
// 9964 section 3), which is also how the ML-DSA composites this service
// signs with are written (`ML-DSA-87-ES384` and the rest, at their
// provisional names). `oct` is not a public key, so it does not match, and
// neither does a type nobody registered. Other members are allowed: RFC
// 7517 section 4 lets a key carry members it does not define. A private
// member is not this schema's business, but the credential check's.
const JWK_PUBLIC = {
  type: 'object',
  required: ['kty'],
  properties: {
    kty: { enum: ['RSA', 'EC', 'OKP', 'AKP'] },
    use: { type: 'string' },
    key_ops: { type: 'array', items: { type: 'string' }, uniqueItems: true },
    alg: { type: 'string' },
    kid: { type: 'string' },
    x5u: { type: 'string', format: 'uri' },
    // RFC 7517 section 4.7: base64, not base64url, and padded.
    x5c: { type: 'array', minItems: 1,
           items: { type: 'string', pattern: '^[A-Za-z0-9+/]+={0,2}$' } },
    x5t: B64U,
    'x5t#S256': B64U
  },
  allOf: [
    { if: { properties: { kty: { const: 'RSA' } } },
      then: { required: ['n', 'e'], properties: { n: B64U, e: B64U } } },
    { if: { properties: { kty: { const: 'EC' } } },
      then: { required: ['crv', 'x', 'y'],
              properties: { crv: { enum: ['P-256', 'P-384', 'P-521',
                                          'secp256k1'] },
                            x: B64U, y: B64U } } },
    { if: { properties: { kty: { const: 'OKP' } } },
      then: { required: ['crv', 'x'],
              properties: { crv: { enum: ['Ed25519', 'Ed448', 'X25519',
                                          'X448'] },
                            x: B64U } } },
    { if: { properties: { kty: { const: 'AKP' } } },
      then: { required: ['alg', 'pub'], properties: { pub: B64U } } }
  ]
};

// The setting choosing whether a credential in a free-form value is refused
// (`block`, the default) or only logged (`log`).
const CREDENTIAL_SETTING = 'security.freeFormCredentials';

// How long a model that would not compile is answered from the memory of
// that failure before one request compiles it again.
import CommonProperties = require('./properties');
const RETRY_MS = CommonProperties.RETRY_MS;

// A distinct failure is logged once; the bound keeps a shape that varies by
// request from growing this set without limit.
const MAX_LOGGED = CommonProperties.MAX_LOGGED;

const FAILED_BODY = JSON.stringify({
  error: 'server_error',
  error_description: 'The service could not produce a valid answer.'
});

interface Deps {
  log: Json;
  mark: (res: Json, code: string) => unknown;
  tag: (code: string) => string;
  // The clock the retry window is read on; a test passes its own.
  now?: () => number;
  // `block` or `log`: what a credential in a free-form value does. Read at
  // each finding, never cached, so a change applies at the next answer; a
  // test passes its own.
  credentialMode?: () => string;
}

// One thing the `x-free-form` keyword found in the answer being checked.
interface Finding {
  kind: 'credential' | 'bounds' | 'specification';
  // Where the free-form value is, as a JSON Pointer with every array index
  // written `*`, so one place in a list of rows is one place.
  place: string;
  // The member's path inside it, by name (`/keys/*/d`), what was exceeded
  // (`depth 40`), or how it does not meet its specification's schema.
  what: string;
}

interface Unbuildable {
  at: number;
  message: string;
}

interface Installed {
  documentOf: () => Json;
  refusal: Json;
  built: Json;
  exact: Map<string, Json>;
  templated: { method: string; pattern: RegExp; operation: Json }[];
  components: Json;
}

class ResponseModels {
  private readonly deps: Deps;

  private ajv: Json;

  private readonly validators = new Map<Json, Json>();

  private readonly unbuildable = new Map<Json, Unbuildable>();

  private pollutionSaid = '';

  private prefixes: string[] = [];
  private readonly logged = new Set<string>();

  private failures = 0;

  // What the `x-free-form` keyword found in the answer `problemOf()` is
  // checking, or null between answers. One list, because the check is
  // synchronous: nothing else validates while it is set.
  private findings: Finding[] | null = null;

  // The specifications' validators (#2672), compiled on first use: `openapi`
  // and `jwk`, each a function, or `null` once its compile failed, which
  // is said once and stops that check in this process rather than failing
  // an answer: the check only ever logs.
  private readonly specValidators = new Map<string, Json>();

  private specAjv: Json = null;

  // THE MEMBER NAMES A CREDENTIAL TRAVELS UNDER, compared after the name is
  // lowercased and every `_` and `-` removed (`client_secret`, `clientSecret`
  // and `client-secret` are one name). A member counts only when its value is
  // a NON-EMPTY STRING that is not a MASK (`MASK`): a credential is a string,
  // and the same names are schema keys in the OpenAPI documents this service
  // relays as free-form (`properties.password` is a schema object there),
  // flags elsewhere (`password: true` on the `portal.activate` audit row),
  // and `(withheld)` where a careful site already masked the value
  // (`admin-core/dual_control.ts`'s held bodies).
  //
  // **THE LIST, AND WHAT WAS LEFT OFF (#2670).** It was held against every
  // answer the in-process suite builds (`tests/openapi_response_models.js`'s
  // `--build` child: every plain management read, the seeded drill-downs,
  // `getUsers`, the documents), with a list widened to anything containing
  // password, secret, private, token, key, seed, otp, passphrase, credential,
  // cookie or session, and against the source of every audit row. What it
  // found:
  //
  //   * `password` twice, both in the account API document's request
  //     examples, which `ILLUSTRATIONS` leaves unread;
  //   * `sessionId` in audit details: a session's stable `sid`, which names
  //     a session and opens none, so no session name is on the list;
  //   * `token_endpoint`, `end_session_endpoint` in an Entity
  //     Configuration: URLs, so no substring is matched, only whole names;
  //   * **bare `secret`**, from the source: `application.secret-revealed`
  //     records WHICH secret was revealed (`secret: 'registration-access-
  //     token'` or a secret's id), and every audit page holding one such
  //     row would have been a 500. A bare `secret` names things that are
  //     not one as readily as things that are, so only `client_secret` is
  //     here, the name RFC 6749 and RFC 7591 give the one a partner's or a
  //     client's document could carry.
  //
  // What is left is the four names a credential travels under in the
  // documents this service relays — RFC 6749's `client_secret` and
  // `refresh_token`, a `password`, and a `private_key` — and a value under
  // any of them is never something an administrator's page needs to show.
  static CREDENTIAL_NAMES: Set<string> = new Set([
    'password', 'clientsecret', 'privatekey', 'refreshtoken'
  ]);

  // A VALUE THAT IS ALREADY A MASK, which a credential-named member may hold
  // without being one: `(withheld)` (dual control), `[redacted]`, `***`.
  static MASK = /^(\*+|[[(<]?(withheld|redacted|hidden|masked|sealed|set)[\])>]?)$/i;

  // THE PRIVATE MEMBERS OF A JWK (RFC 7518 sections 6.2.2, 6.3.2, 6.4; RFC
  // 8037 section 2 for OKP's `d`; RFC 9964 section 3 for AKP's `priv`, the
  // ML-DSA seed, which is also how the composite ML-DSA keys this service
  // signs with are written), in an object whose `kty` is a string: a
  // JWK Set, a device key and a federation statement's `jwks` are public
  // keys, and any of these in one is the private key. `k` is the key itself
  // only where `kty` is `oct` (RFC 7518 section 6.4.1), and is checked there
  // alone. `oth` is RSA's other primes, an array.
  static JWK_PRIVATE: Set<string> = new Set([
    'd', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'priv'
  ]);

  // THE MEMBERS AN OPENAPI DOCUMENT ILLUSTRATES WITH, left unread inside a
  // place marked `x-free-form-kind: openapi`. The documents this service
  // publishes about its own APIs are generated from `models/api/*.tsp`, and
  // their request examples carry what a caller would send — a `password`
  // for `/account-api/reset-password` and `/account-api/activation` — written
  // in this repository and reviewed there, not relayed from anybody. Held
  // against the in-process suite, those two were the only credential names
  // the whole of its answers carried (#2670), and refusing them would have
  // made `GET /admin-api/account-api` a 500. Everything else in such a place
  // is still read, so a credential anywhere but an illustration is found.
  static ILLUSTRATIONS: Set<string> = new Set(['example', 'examples']);

  // THE BOUNDS OF ONE FREE-FORM VALUE, logged and never refused (#2670): its
  // nesting below the place, and how many members and elements it holds.
  // Set above the largest value the in-process suite builds, the published
  // OpenAPI documents' insides, which are this service's own.
  static MAX_DEPTH = 64;

  static MAX_NODES = 250000;

  constructor(deps: Deps) {
    this.deps = deps;
    this.ajv = this.freshAjv();
  }

  private freshAjv(): Json {
    this.deps.log.debug("Entering ResponseModels.freshAjv().");
    const self = this;
    // `coerceTypes` off and no defaults: a validator must not change what it
    // is reading. `strict: false` for `examples` and the other `x-` members.
    const ajv = new Ajv({ strict: false, allErrors: true,
                          coerceTypes: false, useDefaults: false });
    addFormats(ajv);
    // `x-free-form` IS A KEYWORD (#2670): compiled once with the model, and
    // run on the value ajv found at that place. It never fails validation:
    // what it finds goes to `findings`, and `problemOf()` decides, so that
    // a finding is reported under its own code and the setting is read once
    // per answer rather than inside ajv.
    ajv.addKeyword({
      keyword: 'x-free-form',
      schemaType: 'string',
      errors: false,
      validate: function (reason: Json, data: Json, parent: Json,
                          cxt: Json): boolean {
        if (self.findings) {
          self.inspect(data, String((cxt && cxt.instancePath) || ''),
                       self.findings,
                       String((parent && parent['x-free-form-kind']) || ''),
                       String((cxt && cxt.parentDataProperty) || ''));
        }
        return true;
      }
    });
    this.deps.log.debug("Leaving ResponseModels.freshAjv().");
    return ajv;
  }

  /**
   * What a free-form value carries that it should not: a member named like a
   * credential holding a string, a JWK's private member, and whether it is
   * deeper or larger than the bounds. Names only, never a value. Iterative,
   * so a deep value cannot exhaust the stack, and it walks the whole value:
   * a bound breached is reported, never a reason to stop looking.
   *
   * @param value - the value at the place
   * @param at - the place, as ajv's instance path
   * @param out - where each finding is added
   * @param kind - the model's `x-free-form-kind`, or ''. `openapi` (a piece
   *   of an OpenAPI document this service generates from its own models)
   *   leaves `example` and `examples` unread: see `ILLUSTRATIONS`. It is
   *   also held to the OpenAPI 3.1 meta-schema (#2672).
   * @param member - the member name the value is at, which says which part
   *   of an OpenAPI document it is
   */
  inspect(value: Json, at: string, out: Finding[], kind?: string,
          member?: string): void {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.inspect().");
    const place = ResponseModels.normalised(at) || '/';
    const names = ResponseModels.CREDENTIAL_NAMES;
    const jwk = ResponseModels.JWK_PRIVATE;
    const illustrations = kind === 'openapi';
    const seen = new Set<string>();
    const self = this;
    const keys: { v: Json; path: string }[] = [];
    const add = function (kind: 'credential' | 'bounds' | 'specification',
                          what: string) {
      log.debug("Entering ResponseModels.inspect() add().");
      const key = kind + ' ' + what;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ kind: kind, place: place, what: what });
      }
      log.debug("Leaving ResponseModels.inspect() add().");
    };
    const stack: { v: Json; path: string; depth: number }[] =
      [{ v: value, path: '', depth: 0 }];
    let nodes = 0;
    let deepest = 0;
    while (stack.length > 0) {
      const one = stack.pop() as { v: Json; path: string; depth: number };
      const v = one.v;
      if (v === null || typeof v !== 'object') {
        continue;
      }
      if (one.depth > deepest) {
        deepest = one.depth;
      }
      if (Array.isArray(v)) {
        nodes += v.length;
        for (let i = 0; i < v.length; i++) {
          stack.push({ v: v[i], path: one.path + '/*', depth: one.depth + 1 });
        }
        continue;
      }
      // Own members only: a walk of somebody else's value never reads what
      // a polluted prototype would add (`notePollution()`).
      const members = Object.keys(v);
      nodes += members.length;
      const kty = typeof v.kty === 'string' ? v.kty : null;
      if (kty !== null) {
        keys.push({ v: v, path: one.path || '/' });
      }
      for (const k of members) {
        const child = v[k];
        if (illustrations && ResponseModels.ILLUSTRATIONS.has(k)) {
          continue;
        }
        const filled = typeof child === 'string' && child.length > 0 &&
          !ResponseModels.MASK.test(child);
        const path = one.path + '/' + ResponseModels.escaped(k);
        if (filled &&
            names.has(k.toLowerCase().replace(/[_-]/g, ''))) {
          add('credential', path);
        } else if (kty !== null && jwk.has(k) &&
                   (filled || (k === 'oth' && Array.isArray(child) &&
                               child.length > 0))) {
          add('credential', path);
        } else if (kty === 'oct' && k === 'k' && filled) {
          add('credential', path);
        }
        stack.push({ v: child, path: path, depth: one.depth + 1 });
      }
    }
    if (deepest > ResponseModels.MAX_DEPTH) {
      add('bounds', 'depth ' + deepest + ' over ' + ResponseModels.MAX_DEPTH);
    }
    if (nodes > ResponseModels.MAX_NODES) {
      add('bounds', 'size ' + nodes + ' members and elements over ' +
          ResponseModels.MAX_NODES);
    }
    // THE SPECIFICATIONS' SCHEMAS (#2672), after the walk that found the
    // keys, so a value is read once for names and then validated where it
    // claims to be something with a schema.
    keys.forEach(function (key: { v: Json; path: string }) {
      const wrong = self.specProblem('jwk', key.v);
      if (wrong) {
        add('specification', 'the JWK at ' + key.path + ' is not an RFC ' +
            '7517 public key: ' + wrong);
      }
    });
    if (kind === 'openapi' && member && OPENAPI_ROOT.indexOf(member) >= 0) {
      const wrong = this.specProblem('openapi',
                                     ResponseModels.asDocument(member, value));
      if (wrong) {
        add('specification', 'its OpenAPI document\'s ' + member + ' is not ' +
            'OpenAPI 3.1: ' + wrong);
      }
    }
    log.debug("Leaving ResponseModels.inspect().");
  }

  /**
   * A document the OpenAPI 3.1 meta-schema can be asked about, holding one
   * root member's value: the place is a member of a document, and the
   * meta-schema describes a whole one. What is filled in is the least the
   * root requires (`openapi`, `info`, and one of `paths`, `components`,
   * `webhooks`), so a mismatch is the value's.
   *
   * @param member - the root member the value is
   * @param value - its value
   * @returns the document
   */
  static asDocument(member: string, value: Json): Json {
    helpers.log.debug("Entering ResponseModels.asDocument().");
    const doc: Json = { openapi: '3.1.1', info: { title: '-', version: '-' } };
    doc[member] = value;
    if (!('paths' in doc) && !('components' in doc) && !('webhooks' in doc)) {
      doc.paths = {};
    }
    helpers.log.debug("Leaving ResponseModels.asDocument().");
    return doc;
  }

  /**
   * How a value fails a specification's schema, or '' where it meets it:
   * key names and schema keywords, never a value, as `describeErrors()`
   * says. A validator that would not compile checks nothing (said once).
   *
   * @param which - `openapi` or `jwk`
   * @param value - the value
   * @returns the description, or ''
   */
  specProblem(which: string, value: Json): string {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.specProblem(). " + which);
    const validate = this.specValidator(which);
    if (!validate || validate(value)) {
      log.debug("Leaving ResponseModels.specProblem(). Meets it.");
      return '';
    }
    log.debug("Leaving ResponseModels.specProblem(). Does not.");
    return this.describeErrors(validate.errors).split('; ').slice(0, 3)
      .join('; ');
  }

  private specValidator(which: string): Json {
    const { log, tag } = this.deps;
    log.debug("Entering ResponseModels.specValidator(). " + which);
    if (this.specValidators.has(which)) {
      log.debug("Leaving ResponseModels.specValidator(). Compiled.");
      return this.specValidators.get(which);
    }
    let validate: Json = null;
    try {
      if (!this.specAjv) {
        // JSON Schema 2020-12, the meta-schema's dialect; the same options
        // as the models' ajv: a validator never changes what it reads.
        this.specAjv = new Ajv2020({ strict: false, allErrors: true,
                                     coerceTypes: false, useDefaults: false });
        addFormats(this.specAjv);
        // The meta-schema's own format for a media type range (RFC 9110
        // section 12.5.1). ajv has none, and an unknown format would be
        // said on the console at every compile; it only names keys here.
        this.specAjv.addFormat('media-range', true);
      }
      validate = this.specAjv.compile(which === 'openapi'
        ? ResponseModels.openapiMeta() : JWK_PUBLIC);
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.specValidator(): " +
                ((e && e.message) || e));
      (log.warn || log.error).call(log, tag('STS-API-0151') + 'The ' +
        which + ' schema would not compile, so this process does not hold ' +
        'free-form values to it: ' + String((e && e.message) || e));
      validate = null;
    }
    this.specValidators.set(which, validate);
    log.debug("Leaving ResponseModels.specValidator().");
    return validate;
  }

  /**
   * The pinned OpenAPI 3.1 meta-schema, as this process compiles it: the
   * copy, with its four `$dynamicRef: "#meta"` written as `$ref` to its own
   * `$defs/schema`. The dynamic reference exists so that the dialect's
   * schema (`schema-base`) can extend what a Schema Object is; in this
   * iteration nothing extends it, so it resolves to `$defs/schema`, and the
   * two mean the same. ajv 8 resolved it otherwise: it applied the Media
   * Type Object's `unevaluatedProperties: false` to the Schema Object
   * inside it, and every one of this service's six documents failed on
   * every schema's `type` and `$ref`. With the substitution all six meet
   * it, which `tests/openapi_response_models.js` holds.
   *
   * @returns the schema to compile
   */
  static openapiMeta(): Json {
    helpers.log.debug("Entering ResponseModels.openapiMeta().");
    const text = JSON.stringify(OPENAPI_META)
      .split('"$dynamicRef":"#meta"').join('"$ref":"#/$defs/schema"');
    helpers.log.debug("Leaving ResponseModels.openapiMeta().");
    return JSON.parse(text);
  }

  // A JSON Pointer with every array index written `*`: one place in a list of
  // rows is one place to the logged-once set, which a per-row line would
  // grow without bound.
  private static normalised(pointer: string): string {
    helpers.log.debug("Entering ResponseModels.normalised().");
    helpers.log.debug("Leaving ResponseModels.normalised().");
    return pointer.replace(/\/[0-9]+(?=\/|$)/g, '/*');
  }

  // A member name as a JSON Pointer segment (RFC 6901 section 3), cut short:
  // a name is somebody else's data, and a log line is not the place for a
  // long one. Called for every member of every free-form value, so no
  // Entering/Leaving pair, which would drown the log at debug on a path this
  // hot.
  private static escaped(name: string): string {
    const short = name.length > 64 ? name.slice(0, 64) + '…' : name;
    return short.replace(/~/g, '~0').replace(/\//g, '~1');
  }

  /**
   * Whether a credential in a free-form value refuses the answer: the
   * setting, read now. Anything but `log` is `block`, so a value the setting
   * cannot hold, or a setting that cannot be read, refuses.
   *
   * @returns true where the answer is refused
   */
  blocksCredentials(): boolean {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.blocksCredentials().");
    let mode = 'block';
    try {
      mode = this.deps.credentialMode ? this.deps.credentialMode()
        : String(config.value(CREDENTIAL_SETTING));
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.blocksCredentials(): " +
                ((e && e.message) || e));
      // Read as the default: refusing is the safe side of a setting that
      // cannot be read.
      mode = 'block';
    }
    log.debug("Leaving ResponseModels.blocksCredentials(). " + mode);
    return mode !== 'log';
  }

  /**
   * Holds every answer under `prefix` to the document `documentOf()` builds.
   * Called first in an API's `registerRoutes()`: express applies middleware
   * only to the routes added after it.
   *
   * @param app - the express app
   * @param prefix - the API's base path
   * @param documentOf - builds the OpenAPI document; asked once, at the first
   *   answer, because some operation tables are complete only by then
   * @param refusal - the model of this API's refusal, for a path no operation
   *   documents: an action nobody defined, which its `:action` route refuses
   */
  install(app: Json, prefix: string, documentOf: () => Json,
          refusal: Json): void {
    const self = this;
    this.deps.log.debug("Entering ResponseModels.install(). " + prefix);
    const installed = this.installed(documentOf, refusal);
    this.prefixes.push(prefix);
    app.use(prefix, function (req: Json, res: Json, next: Json) {
      self.wrap(installed, req, res);
      next();
    });
    this.deps.log.debug("Leaving ResponseModels.install().");
  }

  /**
   * An exception no handler caught, on a published API, answered as that API
   * answers: JSON and the same sentence, where Express's own would be an HTML
   * page no model declares. Called once, after every route is registered,
   * because Express reaches an error handler only if it comes after the route
   * that threw. A status below 500 is somebody else's and passes. Plug-in
   * handlers registered with `ResponseHandler` run before this answer and,
   * when it declines, after it; with none registered the answer is this one.
   *
   * @param app - the express app
   */
  answerExceptions(app: Json): void {
    const self = this;
    this.deps.log.debug("Entering ResponseModels.answerExceptions().");
    function answer(err: Json, req: Json, res: Json, next: Json): Json {
      if (ResponseHandler.offer('route', err, req, res, function () {
        if (res.headersSent || Number(err && err.status) < 500) {
          return false;
        }
        self.reportException(req, res, err);
        // error-code: none — `reportException()` marked STS-API-0140.
        res.status(HttpStatus.INTERNAL_SERVER_ERROR).set('Cache-Control',
                                                         'no-store')
           .type('application/json');
        res.send(FAILED_BODY);
        return true;
      })) {
        return undefined;
      }
      return next(err);
    }
    // Keep the API-specific handlers first so their plugins retain the
    // existing ordering, then cover unprefixed routes and errors bubbling
    // out of mounted routers. Without this last handler Express sends its
    // default HTML 500 for a synchronous throw outside a published API.
    this.prefixes.forEach(function (prefix: string) {
      app.use(prefix, answer);
    });
    app.use(answer);
    this.deps.log.debug("Leaving ResponseModels.answerExceptions().");
  }

  private reportException(req: Json, res: Json, err: Json): void {
    const { log, mark, tag } = this.deps;
    log.debug("Entering ResponseModels.reportException().");
    mark(res, 'STS-API-0140');
    const line = req.method + ' ' + require('./audit').requestPath(req) +
      ': ' + String((err && err.message) || err);
    if (!this.logged.has(line) && this.logged.size < MAX_LOGGED) {
      this.logged.add(line);
      log.error(tag('STS-API-0140') + 'A handler threw and nothing caught ' +
                'it: ' + line);
    }
    log.debug("Leaving ResponseModels.reportException().");
  }

  /**
   * The record `install()` keeps for one document. Separate so that a test can
   * check one answer with no express app.
   *
   * @param documentOf - builds the document
   * @param refusal - the API's refusal model
   * @returns the record
   */
  installed(documentOf: () => Json, refusal?: Json): Installed {
    this.deps.log.debug("Entering ResponseModels.installed().");
    this.deps.log.debug("Leaving ResponseModels.installed().");
    return { documentOf: documentOf,
             refusal: refusal ? { schema: refusal } : null,
             built: null, exact: new Map(),
             templated: [], components: null };
  }

  // Runs per request: a handler answering pays for one closure here and for
  // the check in `send`, so no Entering/Leaving pair, which would drown the
  // log at debug on a path this hot.
  private wrap(installed: Installed, req: Json, res: Json): void {
    const self = this;
    const send = res.send;
    // THE REQUEST AS IT ARRIVED, read now and not at the send: a handler can
    // change `req.url` on the way (a sign-in ticket removed from the query, or
    // through an accessor on HTTP/2), and the answer is still to what was asked.
    const arrived = {
      method: req.method, baseUrl: '',
      path: String(req.baseUrl || '') + String(req.path || '')
    };
    res.send = function (body: Json) {
      // Express's `send(object)` calls `json()`, which calls `send(string)`.
      // Only the last of those is the answer, so an object goes round again.
      if (body !== null && typeof body === 'object' &&
          !Buffer.isBuffer(body)) {
        return send.call(this, body);
      }
      res.send = send;
      const problem = self.problemOf(installed, arrived, res, body);
      if (!problem) {
        return send.call(this, body);
      }
      self.report(req, res, problem);
      res.removeHeader('Content-Disposition');
      res.removeHeader('ETag');
      // error-code: none — `report()` above marked STS-API-0139.
      res.status(HttpStatus.INTERNAL_SERVER_ERROR).set('Cache-Control',
                                                       'no-store')
         .type('application/json');
      return send.call(this, FAILED_BODY);
    };
  }

  /**
   * What is wrong with an answer, or null where it is what the document says.
   *
   * @param installed - the document's record
   * @param req - the request
   * @param res - the response, carrying its status and media type
   * @param body - the string or Buffer about to be sent
   * @returns `{ operation, status, where }`, or null
   */
  problemOf(installed: Installed, req: Json, res: Json, body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.problemOf().");
    const status = String(res.statusCode);
    const media = String(res.get('Content-Type') || '').split(';')[0].trim()
      .toLowerCase();
    const path = String(req.baseUrl || '') + String(req.path || '');
    let operation: Json;
    try {
      operation = this.operationFor(installed, req.method, path);
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.problemOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving ResponseModels.problemOf(). No document.");
      return { operation: req.method + ' ' + path, status: status,
               where: 'the document could not be built' };
    }
    const name = req.method + ' ' + path;
    if (!operation) {
      log.debug("Leaving ResponseModels.problemOf(). Undocumented.");
      return this.undocumentedProblem(installed, name, status, media, body);
    }
    const opName = operation.operationId || name;
    // A REFUSAL BY THE TRANSACTION REGISTRY (#2491) is held to the
    // operation's `default` model, the refusal every operation declares,
    // whatever its status. The registry refuses before the handler runs,
    // at 400, 401, 403, 409 or 503 with `{ ok, errors, error }`, and an
    // operation that declares its own closed model at one of those
    // statuses (`deleteUser`'s 400 is `UserDeleted`) has no `error`
    // member: held to that model, a missing Iya-Transaction-ID under
    // `transactions.enforce=on` was answered 500. The registry marks the
    // response itself (`Transactions.sendRefusal()`), so no handler's
    // answer is ever checked this way.
    const registry = !!(res.locals && res.locals.transactionRefusal) &&
      Number(status) >= HttpStatus.BAD_REQUEST && !!operation.responses.default;
    const declared = registry ? operation.responses.default :
      (operation.responses[status] || operation.responses.default);
    if (!declared) {
      log.debug("Leaving ResponseModels.problemOf(). Undeclared status.");
      return { operation: opName, status: status,
               where: 'a status the operation does not declare' };
    }
    const hasBody = body !== undefined && body !== null &&
      (Buffer.isBuffer(body) ? body.length > 0 : String(body).length > 0);
    const content = declared.content || null;
    if (!hasBody) {
      log.debug("Leaving ResponseModels.problemOf(). No body.");
      return null;
    }
    if (!content || !content[media]) {
      log.debug("Leaving ResponseModels.problemOf(). Undeclared media type.");
      return { operation: opName, status: status,
               where: 'a media type the status does not declare: ' + media };
    }
    // `application/jsonl` is one JSON value a line, so its body as a whole is
    // text: parsed as one value, an answer of two lines was a 500 (#3028).
    if (!/json/.test(media) || media === 'application/jsonl') {
      log.debug("Leaving ResponseModels.problemOf(). Not JSON.");
      return null;
    }
    let parsed: Json;
    try {
      parsed = JSON.parse(Buffer.isBuffer(body) ? body.toString('utf8') :
        String(body));
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.problemOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving ResponseModels.problemOf(). Not parsable.");
      return { operation: opName, status: status,
               where: 'the body is not JSON' };
    }
    // A model that will not compile is a problem with this answer, never an
    // exception: thrown from `res.send`, a handler's catch would put ajv's
    // sentence about the schema in the caller's answer (the first live run).
    let validate: Json;
    try {
      validate = this.validatorFor(installed, content[media]);
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.problemOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving ResponseModels.problemOf(). Will not compile.");
      return { operation: opName, status: status,
               where: 'the model does not compile: ' +
                      String((e && e.message) || e) };
    }
    const found: Finding[] = [];
    this.findings = found;
    let valid = false;
    try {
      valid = validate(parsed);
    } finally {
      this.findings = null;
    }
    if (!valid) {
      log.debug("Leaving ResponseModels.problemOf(). Invalid.");
      return { operation: opName, status: status,
               where: this.describeErrors(validate.errors) };
    }
    if (found.length === 0) {
      log.debug("Leaving ResponseModels.problemOf(). Valid.");
      return null;
    }
    // The setting is read once per answer, and only for an answer that has
    // something for it to decide.
    const blocking = found.some(function (f: Finding) {
      return f.kind === 'credential';
    }) && this.blocksCredentials();
    const leaks = this.noteFindings(opName, status, res, found, blocking);
    if (leaks && blocking) {
      log.debug("Leaving ResponseModels.problemOf(). A credential.");
      return { operation: opName, status: status, code: CREDENTIAL,
               where: leaks };
    }
    log.debug("Leaving ResponseModels.problemOf(). Valid, findings noted.");
    return null;
  }

  // What the keyword found in an answer that met its model: each finding
  // logged once per operation, status, place and member, a credential marked
  // on the response (its audit row carries the code whether or not the answer
  // is refused). Answers the credential places as one string for the
  // refusal's line, or '' where there was none.
  private noteFindings(operation: string, status: string, res: Json,
                       found: Finding[], blocking: boolean): string {
    const { log, mark, tag } = this.deps;
    log.debug("Entering ResponseModels.noteFindings().");
    const self = this;
    const leaks: string[] = [];
    found.forEach(function (f: Finding) {
      const where = f.place + ' ' + f.what;
      if (f.kind === 'credential') {
        leaks.push(where);
        return;
      }
      if (f.kind === 'specification') {
        // Once per operation, status and place (#2672): how a partner's
        // value fails can vary by answer, and each way is not news.
        const at = operation + ' answered ' + status + ': a free-form ' +
          'value at ' + f.place;
        if (!self.logged.has('specification ' + at) &&
            self.logged.size < MAX_LOGGED) {
          self.logged.add('specification ' + at);
          (log.warn || log.error).call(log, tag('STS-API-0151') +
            'An answer relays a value that does not meet its ' +
            'specification\'s schema, and was sent: ' + at + ': ' + f.what);
        }
        return;
      }
      const line = operation + ' answered ' + status + ': a free-form value ' +
        'at ' + f.place + ' is beyond its bound (' + f.what + ')';
      if (!self.logged.has(line) && self.logged.size < MAX_LOGGED) {
        self.logged.add(line);
        // `warn` where the logger has it: a bound says something odd
        // arrived, not that anything failed.
        (log.warn || log.error).call(log, tag('STS-API-0150') +
          'An answer carries a free-form value larger or deeper than ' +
          'expected, and was sent: ' + line);
      }
    });
    if (leaks.length === 0) {
      log.debug("Leaving ResponseModels.noteFindings(). No credential.");
      return '';
    }
    mark(res, 'STS-API-0149');
    const said = 'a member named like a credential in a free-form value: ' +
      leaks.slice(0, 8).join('; ');
    // The refusal's line is `report()`'s; only an answer that is SENT is
    // said here, so the operator is told each once either way.
    if (!blocking) {
      const line = operation + ' answered ' + status + ': ' + said;
      // Its own key: the same answer refused earlier, under `block`, was
      // said by `report()` under the same words, and a change of the
      // setting is a new thing to say.
      if (!this.logged.has('sent ' + line) &&
          this.logged.size < MAX_LOGGED) {
        this.logged.add('sent ' + line);
        log.error(tag('STS-API-0149') + 'An answer carries what looks like a ' +
                  'credential where its model is free-form, and was sent ' +
                  'because ' + CREDENTIAL_SETTING + ' is log: ' + line);
      }
    }
    log.debug("Leaving ResponseModels.noteFindings().");
    return said;
  }

  // A path no operation documents may refuse: the document lists each action
  // at its concrete URL, and `/x/nonsense` reaches the `:action` route, whose
  // refusal is the right answer. It may not answer anything else in JSON. A
  // body that is not JSON is left alone: Express's own 404 is `Cannot GET`.
  private undocumentedProblem(installed: Installed, name: string,
                              status: string, media: string,
                              body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.undocumentedProblem().");
    if (!/json/.test(media)) {
      log.debug("Leaving ResponseModels.undocumentedProblem(). Not JSON.");
      return null;
    }
    const nothing = { operation: name, status: status,
                      where: 'no operation in the document' };
    if (Number(status) < HttpStatus.BAD_REQUEST || !installed.refusal) {
      log.debug("Leaving ResponseModels.undocumentedProblem(). No operation.");
      return nothing;
    }
    let parsed: Json;
    try {
      parsed = JSON.parse(Buffer.isBuffer(body) ? body.toString('utf8') :
        String(body));
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.undocumentedProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving ResponseModels.undocumentedProblem(). Unparsable.");
      return nothing;
    }
    let validate: Json;
    try {
      validate = this.validatorFor(installed, installed.refusal);
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.undocumentedProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving ResponseModels.undocumentedProblem(). No model.");
      return { operation: name, status: status,
               where: 'the refusal model does not compile' };
    }
    const valid = validate(parsed);
    log.debug("Leaving ResponseModels.undocumentedProblem(). " + valid);
    return valid ? null : { operation: name, status: status,
                            where: this.describeErrors(validate.errors) };
  }

  /**
   * How many answers this process has refused to send.
   *
   * @returns the count
   */
  failureCount(): number {
    this.deps.log.debug("Entering ResponseModels.failureCount().");
    this.deps.log.debug("Leaving ResponseModels.failureCount().");
    return this.failures;
  }

  private build(installed: Installed): void {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.build().");
    const doc = installed.documentOf();
    installed.components = doc.components || {};
    Object.keys(doc.paths || {}).forEach(function (path) {
      const template = /[{:]/.test(path);
      const pattern = template ? new RegExp('^' + path
        .replace(/[.*+?^$()|[\]\\]/g, '\\$&')
        .replace(/\{[^}]+\}|:[A-Za-z_]+/g, '[^/]+') + '/?$') : null;
      Object.keys(doc.paths[path]).forEach(function (method) {
        const operation = doc.paths[path][method];
        if (!operation || !operation.responses) {
          return;
        }
        const verb = method.toUpperCase();
        if (template) {
          installed.templated.push({ method: verb, pattern: pattern as RegExp,
                                     operation: operation });
        } else {
          installed.exact.set(verb + ' ' + path, operation);
        }
      });
    });
    installed.built = doc;
    log.debug("Leaving ResponseModels.build().");
  }

  private operationFor(installed: Installed, method: string,
                       path: string): Json {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.operationFor().");
    if (!installed.built) {
      this.build(installed);
    }
    const verb = method === 'HEAD' ? 'GET' : method;
    const trimmed = path.length > 1 ? path.replace(/\/$/, '') : path;
    const exact = installed.exact.get(verb + ' ' + trimmed);
    if (exact) {
      log.debug("Leaving ResponseModels.operationFor(). Exact.");
      return exact;
    }
    const found = installed.templated.find(function (row) {
      return row.method === verb && row.pattern.test(trimmed);
    });
    log.debug("Leaving ResponseModels.operationFor().");
    return found ? found.operation : null;
  }

  private validatorFor(installed: Installed, media: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.validatorFor().");
    let validate = this.validators.get(media);
    if (validate) {
      log.debug("Leaving ResponseModels.validatorFor(). Compiled.");
      return validate;
    }
    const now = this.deps.now ? this.deps.now() : Date.now();
    const failed = this.unbuildable.get(media);
    if (failed && now - failed.at < RETRY_MS) {
      log.debug("Leaving ResponseModels.validatorFor(). Failed lately.");
      throw new Error(failed.message);
    }
    try {
      // `allOf` rather than a spread: a model that is only a `$ref` keeps its
      // target's meaning beside `components`, and this is one shared
      // `components` object behind every validator of the document.
      validate = this.ajv.compile({ allOf: [media.schema || {}],
                                    components: installed.components });
    } catch (e: Json) {
      log.debug("Caught in ResponseModels.validatorFor(): " +
                ((e && e.message) || e));
      // Contained: see the header. The instance is replaced and the failure
      // remembered for this model alone, then thrown on to `problemOf()`,
      // which answers it as this answer's problem.
      this.ajv = this.freshAjv();
      this.unbuildable.set(media, { at: now,
                                    message: String((e && e.message) || e) });
      log.debug("Leaving ResponseModels.validatorFor(). Will not compile.");
      throw e;
    }
    this.unbuildable.delete(media);
    this.validators.set(media, validate);
    log.debug("Leaving ResponseModels.validatorFor().");
    return validate;
  }

  /**
   * The members every plain object and array of this process inherits and a
   * `for…in` would list: none, unless something wrote to `Object.prototype`
   * or `Array.prototype`.
   *
   * @returns their names, sorted
   */
  static inheritedMembers(): string[] {
    helpers.log.debug("Entering ResponseModels.inheritedMembers().");
    const found: string[] = [];
    const probes: Json[] = [{}, []];
    probes.forEach(function (probe: Json) {
      for (const name in probe) {
        if (!Object.prototype.hasOwnProperty.call(probe, name) &&
            found.indexOf(name) < 0) {
          found.push(name);
        }
      }
    });
    helpers.log.debug("Leaving ResponseModels.inheritedMembers().");
    return found.sort();
  }

  // On a refusal only: a polluted prototype refuses EVERY answer, and the line
  // that says so is the one an operator needs first. Said once per set of
  // names, so a process that stays polluted does not repeat it per request.
  private notePollution(): void {
    const { log, tag } = this.deps;
    log.debug("Entering ResponseModels.notePollution().");
    const names = ResponseModels.inheritedMembers();
    const said = names.join(',');
    if (names.length > 0 && said !== this.pollutionSaid) {
      this.pollutionSaid = said;
      log.error(tag('STS-API-0146') + 'Every object in this process inherits ' +
                'members a closed model does not declare, so every answer ' +
                'is refused: ' + names.map(function (n: string) {
                  return '"' + n + '"';
                }).join(', ') + '. Something wrote to Object.prototype or ' +
                'Array.prototype; restart the process.');
    }
    log.debug("Leaving ResponseModels.notePollution().");
  }

  // Names and keywords only: an error's `data` is off (not `verbose`), and a
  // `const` or `enum` value is the document's rather than the answer's.
  private describeErrors(errors: Json[]): string {
    const { log } = this.deps;
    log.debug("Entering ResponseModels.describeErrors().");
    // THE DEEPEST FIRST, EACH SAID ONCE. Where a model is a union, ajv reports
    // every branch: `getUsers`, a list or one person's detail, answered a bad
    // member of the detail as dozens of "additionalProperties" of the list
    // branch at `/`, and the eight this line keeps never reached the member
    // that was wrong. The branch the answer really is goes deepest.
    const depth = function (e: Json): number {
      return String(e.instancePath || '').split('/').length;
    };
    const said = new Set<string>();
    (errors || []).slice().sort(function (a: Json, b: Json) {
      return depth(b) - depth(a);
    }).forEach(function (e: Json) {
      // A member the answer has and the model lacks, or one the schema
      // requires and the value lacks: a name either way, never a value.
      const member = e.params && e.params.additionalProperty
        ? ' "' + e.params.additionalProperty + '"'
        : (e.params && e.params.missingProperty
          ? ' "' + e.params.missingProperty + '"' : '');
      said.add((e.instancePath || '/') + ' ' + e.keyword + member);
    });
    log.debug("Leaving ResponseModels.describeErrors().");
    return Array.from(said).slice(0, 8).join('; ');
  }

  private report(req: Json, res: Json, problem: Json): void {
    const { log, mark, tag } = this.deps;
    log.debug("Entering ResponseModels.report().");
    this.failures += 1;
    const line = problem.operation + ' answered ' + problem.status + ': ' +
      problem.where;
    // A credential in a free-form value (#2670) met its model: it is refused
    // under its own code, already marked by `noteFindings()`, and says so.
    if (problem.code === CREDENTIAL) {
      if (!this.logged.has(line) && this.logged.size < MAX_LOGGED) {
        this.logged.add(line);
        log.error(tag('STS-API-0149') + 'An answer carries what looks like a ' +
                  'credential where its model is free-form, and was not ' +
                  'sent: ' + line);
      }
      log.debug("Leaving ResponseModels.report(). A credential.");
      return;
    }
    mark(res, 'STS-API-0139');
    this.notePollution();
    if (!this.logged.has(line) && this.logged.size < MAX_LOGGED) {
      this.logged.add(line);
      log.error(tag('STS-API-0139') + 'An answer does not match its model and was not ' +
                'sent: ' + line);
    }
    log.debug("Leaving ResponseModels.report().");
  }
}

const shared = new ResponseModels({
  log: helpers.log,
  mark: errorCodes.mark,
  tag: errorCodes.tag
});

export = {
  ResponseModels: ResponseModels,
  CODE: CODE,
  POLLUTED: POLLUTED,
  CREDENTIAL: CREDENTIAL,
  BOUNDS: BOUNDS,
  SPECIFICATION: SPECIFICATION,
  CREDENTIAL_SETTING: CREDENTIAL_SETTING,
  RETRY_MS: RETRY_MS,
  install: function (app: Json, prefix: string, documentOf: () => Json,
                     refusal: Json): void {
    shared.install(app, prefix, documentOf, refusal);
  },
  answerExceptions(app: Json): void {
    shared.answerExceptions(app);
  },
  failureCount: function (): number {
    return shared.failureCount();
  }
};
