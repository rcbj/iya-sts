// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz_request.ts
//
// ---------------------------------------------------------------------------
// WHAT A GATEWAY'S REQUEST SAYS, READ ONE WAY ONLY (#3257).
//
// A gateway asks about a request that something else will serve. If the
// server reads it in another way than this file does, the answer is about
// another request. So anything that two programs may read differently is
// refused, and never read in the more likely way:
//
//   THE PATH     an escape of a character that needs none, or of "/", "\",
//                "%", ";" or a control character; an escape in small letters;
//                bytes that are not UTF-8; "//", "." and ".."; ";"; and a
//                query, unless the rule allows one.
//   A TOKEN      one in the query or in a form, beside the header's.
//   THE HEADERS  one that names another method or another URL, and two names
//                that differ in case only.
//   THE BODY     only where a rule asks for it. One JSON-RPC 2.0 request or
//                notification, whole, as the bytes that were sent: never a
//                batch, an answer, a part of one or a decoded copy. No member
//                may be there twice, whatever its letter case, at any depth.
//
// THE BYTES, NOT THE TEXT. A gateway can send the body as text as well. It
// has then replaced what was not UTF-8 by something else, without saying so.
//
// `why` is for the audit row and names no value. What the caller is told is
// `ext_authz.ts`'s.
//
// A LIBRARY (rule 3): static, and it requires the logger alone.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import AuthzenProperties = require('./properties');

const { log } = helpers;

/** One JSON-RPC message, as far as a rule asks. */
interface Message {
  method: string;
  tool: string;
  // The arguments of a call.
  args: Record<string, unknown>;
  // Its id, null for a notification.
  id: string | number | null;
  // The version of MCP it says it speaks (2026-07-28 or later), or ''.
  version: string;
  // The `requestState` a call came with, or ''.
  state: string;
}

/** The request, read, or why it is refused. */
interface Read {
  why?: string;
  method?: string;
  path?: string;
  query?: boolean;
  headers?: Record<string, string>;
}

// The characters a path may hold as they are: RFC 3986's pchar less ";".
const PLAIN = /^[A-Za-z0-9\-._~!$&'()*+,=:@]$/;

// The escapes of these are read as the character by some and not by others.
const NEVER = /^[/\\%;\u0000-\u001f\u007f]$/;

const METHOD = /^[A-Z]{1,16}$/;

// A header by which a request says it is another one.
const OTHERWISE = Object.freeze(['x-http-method-override', 'x-http-method',
  'x-method-override', 'x-original-url', 'x-rewrite-url',
  'x-original-method', 'x-original-uri', 'x-forwarded-method',
  'x-forwarded-uri', 'x-forwarded-prefix']);

const PAYMENT = Object.freeze(['payee', 'amount', 'currency']);

const PARTIAL = 'x-envoy-auth-partial-body';

const ENVELOPE = Object.freeze(['jsonrpc', 'id', 'method', 'params']);

const PARAMS = Object.freeze(['name', 'arguments', '_meta', 'requestState',
                              'inputResponses']);

const VERSION = 'io.modelcontextprotocol/protocolVersion';

const FORM_TYPE = /^application\/x-www-form-urlencoded\s*(;|$)/i;

const JSON_TYPE = /^application\/json\s*(;\s*charset\s*=\s*"?utf-8"?\s*)?$/i;

/**
 * Reads the request a gateway asks about.
 */
class ExtAuthzRequest {
  /**
   * The method, the path and the headers.
   *
   * @param http - the request's attributes
   * @returns what they are, or why they are refused
   */
  static read(http: any): Read {
    log.debug("Entering ExtAuthzRequest.read().");
    const h = http || {};
    const headers: Record<string, string> = Object.create(null);
    let why = '';
    Object.keys(h.headers || {}).forEach(function (name) {
      const lower = name.toLowerCase();
      if (headers[lower] !== undefined) {
        why = 'two headers whose names differ in case only';
      }
      headers[lower] = String(h.headers[name]);
    });
    const method = String(h.method || '');
    const raw = String(h.path || '');
    const cut = raw.indexOf('?');
    const path = cut < 0 ? raw : raw.slice(0, cut);
    const query = cut < 0 ? String(h.query || '') : raw.slice(cut + 1);
    if (!why && !METHOD.test(method)) {
      why = 'no method, or one that is not in capital letters';
    }
    if (!why && OTHERWISE.some(function (name) {
      return headers[name] !== undefined;
    })) {
      why = 'a header that names another method or URL';
    }
    if (!why && (raw.indexOf('#') >= 0 || h.fragment)) {
      why = 'a fragment';
    }
    why = why || ExtAuthzRequest.pathProblem(path) ||
      (ExtAuthzRequest.carriesToken(query) ? 'an access token in the query'
        : '') || ExtAuthzRequest.formProblem(h, headers);
    log.debug("Leaving ExtAuthzRequest.read(). " + (why || 'Read.'));
    return why ? { why: why } : { method: method, path: path,
      query: cut >= 0 || query !== '', headers: headers };
  }

  /**
   * What is wrong with a path, or ''.
   *
   * @param path - the path as it was sent, with no query
   * @returns the reason
   */
  static pathProblem(path: string): string {
    log.debug("Entering ExtAuthzRequest.pathProblem().");
    const segments = path.split('/');
    let why = '';
    if (path.charAt(0) !== '/' ||
        path.length > AuthzenProperties.EXT_AUTHZ_MAX_PATH) {
      why = 'a path that does not start with "/", or is too long';
    } else if (segments.slice(1, -1).indexOf('') >= 0) {
      why = 'an empty path segment';
    } else {
      segments.slice(1).some(function (one) {
        why = ExtAuthzRequest.segmentProblem(one);
        return !!why;
      });
    }
    log.debug("Leaving ExtAuthzRequest.pathProblem(). " + (why || 'None.'));
    return why;
  }

  // What is wrong with one segment, or ''.
  private static segmentProblem(segment: string): string {
    log.debug("Entering ExtAuthzRequest.segmentProblem().");
    const bytes: number[] = [];
    let why = segment === '.' || segment === '..' ? 'a dot segment' : '';
    for (let i = 0; i < segment.length && !why; i += 1) {
      const one = segment.charAt(i);
      if (one !== '%') {
        why = PLAIN.test(one) ? ''
          : 'a character that a path may not hold as it is';
        bytes.push(one.charCodeAt(0));
        continue;
      }
      const hex = segment.slice(i + 1, i + 3);
      const byte = /^[0-9A-F]{2}$/.test(hex) ? parseInt(hex, 16) : -1;
      const said = byte >= 0 && byte < 128 ? String.fromCharCode(byte) : '';
      if (byte < 0) {
        why = 'an escape that is not two digits or capital letters';
      } else if (said && (PLAIN.test(said) || NEVER.test(said))) {
        why = 'an escape of a character that needs none or may not be one';
      }
      bytes.push(byte);
      i += 2;
    }
    if (!why && ExtAuthzRequest.textOf(Buffer.from(bytes)) === null) {
      why = 'a path that is not UTF-8';
    }
    log.debug("Leaving ExtAuthzRequest.segmentProblem().");
    return why;
  }

  // Bytes as text, or null when they are not UTF-8. A byte order mark is
  // kept, so that it is seen.
  private static textOf(bytes: Buffer): string | null {
    log.debug("Entering ExtAuthzRequest.textOf().");
    let out: string | null = null;
    try {
      out = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
        .decode(bytes);
    } catch (e) {
      log.debug("Caught in ExtAuthzRequest.textOf(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving ExtAuthzRequest.textOf(). " + (out !== null));
    return out;
  }

  // Bytes that were sent, or none.
  private static bytesOf(http: any): Buffer {
    log.debug("Entering ExtAuthzRequest.bytesOf().");
    log.debug("Leaving ExtAuthzRequest.bytesOf().");
    return Buffer.isBuffer(http.raw_body) ? http.raw_body
      : Buffer.from(http.raw_body || []);
  }

  // Why a body is not all there, or not there as it was sent: '' if it is.
  private static bodyProblem(headers: Record<string, string>): string {
    log.debug("Entering ExtAuthzRequest.bodyProblem().");
    const partial = headers[PARTIAL];
    const encoding = headers['content-encoding'];
    const why = partial !== undefined &&
      partial.trim().toLowerCase() !== 'false' ? 'a part of a body'
      : (encoding !== undefined &&
         encoding.trim().toLowerCase() !== 'identity' ? 'an encoded body'
        : '');
    log.debug("Leaving ExtAuthzRequest.bodyProblem(). " + (why || 'None.'));
    return why;
  }

  // A form can have an access token in it too (RFC 6750 section 2.2). One
  // whose body the gateway did not send cannot be looked into.
  private static formProblem(http: any, headers: Record<string, string>):
      string {
    log.debug("Entering ExtAuthzRequest.formProblem().");
    const form = FORM_TYPE.test(String(headers['content-type'] || '').trim());
    const text = form ? ExtAuthzRequest.bytesOf(http).toString('latin1') ||
      String(http.body || '') : '';
    const why = !text ? '' : ExtAuthzRequest.bodyProblem(headers) ||
      (ExtAuthzRequest.carriesToken(text) ? 'an access token in the form'
        : '');
    log.debug("Leaving ExtAuthzRequest.formProblem(). " + (why || 'None.'));
    return why;
  }

  // Whether a query or a form has an access token in it. The server would
  // take that one, and the one in the header was asked about. Some servers
  // part the members at ";" as well.
  private static carriesToken(query: string): boolean {
    log.debug("Entering ExtAuthzRequest.carriesToken().");
    const out = Array.from(new URLSearchParams(query.replace(/;/g, '&'))
      .keys())
      .some(function (name) {
        return name.trim().toLowerCase() === 'access_token';
      });
    log.debug("Leaving ExtAuthzRequest.carriesToken(). " + out);
    return out;
  }

  /**
   * The body as one JSON-RPC message.
   *
   * @param http - the request's attributes
   * @param headers - its headers, names in lower case
   * @returns the message, or why it is refused
   */
  static message(http: any, headers: Record<string, string>):
      { why?: string, message?: Message } {
    log.debug("Entering ExtAuthzRequest.message().");
    const raw = ExtAuthzRequest.bytesOf(http);
    const size = Number(http.size || 0);
    const length = headers['content-length'];
    // Envoy says -1 where the request did not say how long it is, and says
    // of each body whether it is a part of one.
    const unsaid = size === -1 && length === undefined &&
      headers[PARTIAL] !== undefined;
    const problem = ExtAuthzRequest.bodyProblem(headers);
    let why = '';
    if (!raw.length) {
      why = http.body ? 'the body as text and not as bytes'
        : 'no body, where the rules need one';
    } else if (http.body) {
      why = 'two bodies';
    } else if (problem) {
      why = problem;
    } else if ((size !== 0 && size !== raw.length && !unsaid) ||
               (length !== undefined &&
                length.trim() !== String(raw.length))) {
      why = 'a body of another length than the request says';
    } else if (!JSON_TYPE.test(String(headers['content-type'] || ''))) {
      why = 'a body that is not application/json';
    }
    const text = why ? null : ExtAuthzRequest.textOf(raw);
    if (!why && text === null) {
      why = 'a body that is not UTF-8';
    }
    const read = why ? { why: why }
      : ExtAuthzRequest.messageOf(String(text), headers);
    log.debug("Leaving ExtAuthzRequest.message(). " + (read.why || 'Read.'));
    return read;
  }

  // The message in a text.
  private static messageOf(text: string, headers: Record<string, string>):
      { why?: string, message?: Message } {
    log.debug("Entering ExtAuthzRequest.messageOf().");
    let body: any = null;
    let why = '';
    try {
      body = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in ExtAuthzRequest.messageOf(): " +
                ((e && (e as Error).name) || 'not JSON'));
      why = 'a body that is not JSON';
    }
    why = why || (Array.isArray(body) ? 'a batch' : '') ||
      (!body || typeof body !== 'object' ? 'a body that is not an object'
        : '') || ExtAuthzRequest.memberProblem(text);
    const plain = function (value: unknown): boolean {
      log.debug("Entering plain().");
      log.debug("Leaving plain().");
      return !!value && typeof value === 'object' && !Array.isArray(value);
    };
    const id = why ? undefined : body.id;
    if (!why && (Object.keys(body).some(function (name) {
      return ENVELOPE.indexOf(name) < 0;
    }) || body.jsonrpc !== '2.0' || typeof body.method !== 'string' ||
        !body.method || (id !== undefined && typeof id !== 'string' &&
                         typeof id !== 'number') ||
        (body.params !== undefined && !plain(body.params)))) {
      why = 'a body that is not one JSON-RPC 2.0 request';
    }
    const params = why ? {} : body.params || {};
    const call = !why && body.method === 'tools/call';
    if (!why && Object.keys(params).some(function (name) {
      return PARAMS.indexOf(name) < 0 &&
        PARAMS.indexOf(ExtAuthzRequest.folded(name)) >= 0;
    })) {
      why = 'a parameter whose name is another one\'s but for its case';
    }
    if (!why && call && (typeof params.name !== 'string' || !params.name ||
        (params.arguments !== undefined && !plain(params.arguments)))) {
      why = 'a call that names no tool, or whose arguments are no object';
    }
    // The headers of the streamable HTTP transport repeat the message.
    if (!why && ((headers['mcp-method'] !== undefined &&
                  headers['mcp-method'] !== body.method) ||
                 (call && headers['mcp-name'] !== undefined &&
                  headers['mcp-name'] !== params.name))) {
      why = 'a header that says another method or tool than the body';
    }
    log.debug("Leaving ExtAuthzRequest.messageOf(). " + (why || 'Read.'));
    return why ? { why: why } : { message: { method: body.method,
      tool: call ? params.name : '',
      args: (call && params.arguments) || {},
      id: id === undefined ? null : id,
      version: ExtAuthzRequest.versionOf(params, headers),
      state: call && typeof params.requestState === 'string'
        ? params.requestState : '' } };
  }

  // The version of MCP that a request says it speaks, or ''. From 2026-07-28
  // on each request says it twice, in `_meta` and in a header, and the two
  // are the same. A gateway that takes the header away leaves none.
  private static versionOf(params: any, headers: Record<string, string>):
      string {
    log.debug("Entering ExtAuthzRequest.versionOf().");
    const meta = params._meta;
    const said = meta && typeof meta === 'object' ? meta[VERSION] : undefined;
    const out = typeof said === 'string' &&
      said === headers['mcp-protocol-version'] ? said : '';
    log.debug("Leaving ExtAuthzRequest.versionOf(). " + out);
    return out;
  }

  // A name without its case. Both ways: some letters have only one.
  // A HOT PATH, once a member: no Entering/Leaving pair.
  private static folded(name: string): string {
    return name.toUpperCase().toLowerCase();
  }

  /**
   * What is wrong with the members of a JSON text, or ''. `JSON.parse()`
   * keeps the last of two members and says nothing, so the text is read.
   *
   * @param text - a text `JSON.parse()` accepts
   * @returns the reason
   */
  // One pass, and no recursion. The text is JSON, so a string that a ":"
  // follows is a member's name.
  static memberProblem(text: string): string {
    log.debug("Entering ExtAuthzRequest.memberProblem().");
    const open: (Set<string> | null)[] = [];
    let why = '';
    let i = 0;
    while (i < text.length && !why) {
      const one = text.charAt(i);
      if (one === '{' || one === '[') {
        open.push(one === '{' ? new Set<string>() : null);
        why = open.length > AuthzenProperties.EXT_AUTHZ_MAX_DEPTH
          ? 'a body that is too deep' : '';
      } else if (one === '}' || one === ']') {
        open.pop();
      } else if (one === '"') {
        const from = i;
        i += 1;
        while (text.charAt(i) !== '"') {
          i += text.charAt(i) === '\\' ? 2 : 1;
        }
        let after = i + 1;
        while (/[ \t\r\n]/.test(text.charAt(after))) {
          after += 1;
        }
        const names = open[open.length - 1];
        if (names && text.charAt(after) === ':') {
          const name = ExtAuthzRequest.folded(
            JSON.parse(text.slice(from, i + 1)));
          why = names.has(name) ? 'a member that is there twice'
            : (/\p{Cs}/u.test(name) ? 'a member whose name is not text' : '');
          names.add(name);
        }
      }
      i += 1;
    }
    log.debug("Leaving ExtAuthzRequest.memberProblem(). " + (why || 'None.'));
    return why;
  }

  /**
   * What a person is asked to approve of a call. Everything `isApproved()`
   * holds the call to is in it.
   *
   * @param action - the operation
   * @param resource - the resource
   * @param args - the call's arguments
   * @returns an `agent_transaction` without an id
   */
  static transactionOf(action: string, resource: string,
      args: Record<string, unknown>): any {
    log.debug("Entering ExtAuthzRequest.transactionOf().");
    const paid: Record<string, string> = {};
    const details: Record<string, string> = Object.create(null);
    Object.keys(args).forEach(function (name) {
      const given = args[name];
      (PAYMENT.indexOf(name) >= 0 ? paid : details)[name] =
        typeof given === 'string' ? given : JSON.stringify(given);
    });
    log.debug("Leaving ExtAuthzRequest.transactionOf().");
    return Object.assign({ actions: [action], identifier: resource }, paid,
      Object.keys(details).length ? { details: details } : {});
  }

  /**
   * Whether a call is the one a person approved: everything they were shown
   * is an argument of the same value, and there is no argument they were not
   * shown.
   *
   * @param transaction - the approved `agent_transaction`
   * @param args - the call's arguments
   * @returns true when it is
   */
  static isApproved(transaction: any, args: Record<string, unknown>):
      boolean {
    log.debug("Entering ExtAuthzRequest.isApproved().");
    const shown: Record<string, string> = Object.assign(Object.create(null),
      transaction.details || {});
    PAYMENT.forEach(function (name) {
      if (transaction[name] !== undefined) {
        shown[name] = transaction[name];
      }
    });
    const names = Object.keys(args);
    const out = names.length === Object.keys(shown).length &&
      names.every(function (name) {
        const given = args[name];
        return shown[name] !== undefined && shown[name] ===
          (typeof given === 'string' ? given : JSON.stringify(given));
      });
    log.debug("Leaving ExtAuthzRequest.isApproved(). " + out);
    return out;
  }
}

export = ExtAuthzRequest;
