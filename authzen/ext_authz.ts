// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz.ts
//
// ---------------------------------------------------------------------------
// EXTERNAL AUTHORIZATION, THE FORM MANY GATEWAYS SPEAK, OVER AUTHZEN (#3257).
//
//   POST /envoy.service.auth.v3.Authorization/Check      gRPC, unary
//
// A gateway sends the HTTP request it holds and gets a yes or a no. This is
// an ADAPTER, as AuthZEN is one over the XACML engine: the request becomes
// one AuthZEN evaluation, and `authzen.ts` answers it as it answers
// `POST /access/v1/evaluation`, with the same admission of the caller, the
// same application scope, the same agent decision, the same policies, the
// same audit row and the same decision record.
//
// NOTHING IS PERMITTED HERE. What this file can say by itself is no: the
// request cannot be read one way only (`ext_authz_request.ts`), no rule of
// the application names a question for it (`ext_authz_rules.ts`), or its
// token is not good (`ext_authz_token.ts`). `initialize` of an MCP server has
// no yes of its own either.
//
// WHERE IT ANSWERS. On the main listener, which speaks HTTP/2, as an ordinary
// route: dispatched to a request worker, counted, budgeted and logged like
// `/access/v1`. gRPC here is five bytes in front of each message and a status
// in the trailers, so no second server is needed, and none is started.
//
// WHICH REALM. A gateway cannot put a realm in this path. So it is the realm
// that issued the client certificate, or the one of the realm's own listener;
// `/realm/<id>/envoy...` works where a gateway can be told it. Never a
// header. The certificate is only how the realm is chosen: the caller is then
// authenticated in that realm, as at `/access/v1`.
//
// TWO KINDS OF NO, and a gateway treats them apart. It may be set to let a
// request through when it could not ask. So whatever is about the REQUEST is
// a proper denial, with an HTTP status for the client: 401, 403, or 503 when
// the answer could not be established. A gRPC error is only for the gateway
// itself: this is off, it may not ask, its message is not one.
//
// AN APPROVED CALL IS GOOD ONCE. A person approves one transaction, and the
// agent's token for it carries the transaction. A gateway that asks AuthZEN
// itself exchanges that token and the tool holds the call against it. Here
// the gateway passes the token on as it is. So the yes that needed the
// approval is claimed, once for the cluster, and a tool's arguments have to
// be what the person was shown. Only a `tools/call` rule has those to compare,
// so an approval is good for nothing under any other rule.
//
// A FAULT IS A DENIAL TOO. An HTTP 500 is, to a gateway, a service that could
// not be asked, and it may be set to let the request through then. So
// whatever fails from the reading of a check on is answered 503 in the
// protocol's own message, in the last resort by bytes that need no encoder.
//
// A CALL CAN WAIT INSTEAD (#3328, `authzen.extAuthzHoldCalls`, off by default).
// Where the policy's no is one that a person can turn into a yes, this door
// asks them itself, and answers the agent with MCP's own "input required"
// (2026-07-28, Multi Round-Trip Requests) and a state. The agent sends the
// call again with it. The gateway passes that on as any denial's body, so it
// holds nothing and needs to know nothing. `common/agent_held_calls.ts` finds
// the request again and spends the approval once; the policies are then asked
// once more, with it. An older client would take that answer for a result, so
// it is given the ordinary refusal: the version is what the request says in
// its header and in its body, both.
//
// WHAT A CLIENT IS TOLD is a word and a sentence. The code and the reason go
// on the audit row.
// ---------------------------------------------------------------------------

import path = require('path');
import asyncHooks = require('async_hooks');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import LazyModule = require('../common/lazy_module');
import HttpStatus = require('../common/http_status');
import AuthzenProperties = require('./properties');
import ExtAuthzRules = require('./ext_authz_rules');
import ExtAuthzRequest = require('./ext_authz_request');
import ExtAuthzToken = require('./ext_authz_token');
import accessRequests = require('./authzen_access_request');

const { log } = helpers;

type Json = any;

type ProtoLoader = typeof import('@grpc/proto-loader');

// Loaded by the first check, in the process that answers it.
const loader: ProtoLoader = LazyModule.of('@grpc/proto-loader', function () {
  return require('@grpc/proto-loader') as ProtoLoader;
}, log);

const CHECK_PATH = '/envoy.service.auth.v3.Authorization/Check';

const SERVICE = 'envoy.service.auth.v3.Authorization';

const PROTO = path.join(__dirname, 'protos', 'ext_authz.proto');

const GRPC_TYPE = /^application\/grpc(\+proto)?\s*(;|$)/i;

// A message's flag and its length.
const PREFIX = 5;

const APPROVAL = 'urn:sts:xacml:obligation:agent-approval';

// CheckResponse { status { code: UNAVAILABLE }
//                 denied_response { status { code: 503 } } }
const LAST = Buffer.from('0a02080e12050a0308f703', 'hex');
// The version of MCP that has "input required", and the word for it.
const WAITS_IN = '2026-07-28';

const WAITS = 'input_required';

const REQUEST_ID = /^[\x21-\x7e]{1,128}$/;

/** gRPC's own numbers. */
const GRPC = Object.freeze({ OK: 0, INVALID_ARGUMENT: 3,
  PERMISSION_DENIED: 7, RESOURCE_EXHAUSTED: 8, UNIMPLEMENTED: 12,
  INTERNAL: 13, UNAVAILABLE: 14, UNAUTHENTICATED: 16 });

/** What a gateway's client is told. */
const SAID = Object.freeze({
  token_required: 'An access token is needed.',
  invalid_token: 'The access token is not good for this.',
  access_denied: 'The policy did not permit the request.',
  request_refused: 'The request cannot be checked',
  approval_required: 'A person has to approve this first. Ask for a token ' +
    'for it, with an agent_transaction in authorization_details, and send ' +
    'the request again with that token.',
  too_many_requests: 'Too many requests. Try again later.',
  not_approved: 'This call was not approved, or its approval was used, was ' +
    'withdrawn or ran out.',
  input_required: 'A person is asked to approve this call.',
  temporarily_unavailable: 'Whether this is permitted could not be ' +
    'established. Try again.'
});

type Said = keyof typeof SAID;

/** A no, before it is written. */
interface Denial {
  said: Said;
  // For the audit row, where AuthZEN did not write one.
  code?: string;
  why?: string;
  // Said to the client as well: it names no value.
  tell?: boolean;
  approval?: { action: string, resource: string };
  // Seconds, as the AuthZEN door said them.
  retryAfter?: string;
  // A call that waits: its id, and the state to send it again with.
  waits?: { id: string | number, state: string };
}

/** What this door is built from. */
interface ExtAuthzDeps {
  config: Json;
  errorCodes: Json;
  audit: Json;
  realms: Json;
  token: ExtAuthzToken;
  authzen(): Json;
  scopedTo(caller: Json, asked: string): Json;
  application(id: string): Json;
  identity(socket: Json): Json;
  relay(req: Json, res: Json, token: string): boolean;
  claim(options: Json): Promise<Json>;
  held(): Json;
  delegation(id: string): Json;
  personOf(id: string): string;
  decide(evaluation: Json, caller: Json): Json;
}

/**
 * The external authorization door.
 */
class ExtAuthz {
  static readonly CHECK_PATH = CHECK_PATH;

  static readonly CALL_SCOPE = AuthzenProperties.APPROVED_CALL_SCOPE;

  private codec: Json = null;

  /**
   * Builds the door over its dependencies.
   *
   * @param deps - the settings, the audit log, the realms, the token reader,
   *   and loaders for the AuthZEN surface, the directory and the claims
   */
  constructor(private readonly deps: ExtAuthzDeps) {
    log.debug("Entering ExtAuthz.constructor().");
    log.debug("Leaving ExtAuthz.constructor().");
  }

  /**
   * The dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): ExtAuthzDeps {
    log.debug("Entering ExtAuthz.defaultDeps().");
    log.debug("Leaving ExtAuthz.defaultDeps().");
    return {
      config: require('../common/config'),
      errorCodes: require('../common/error_codes'),
      audit: require('../common/audit'),
      realms: require('../common/realms'),
      token: new ExtAuthzToken(ExtAuthzToken.defaultDeps()),
      authzen: function (): Json {
        return require('./authzen');
      },
      scopedTo: function (caller: Json, asked: string): Json {
        const { AuthzenCaller } = require('./authzen_caller');
        return new AuthzenCaller(AuthzenCaller.defaultDeps())
          .gatewayApplicationOf(caller, asked);
      },
      application: function (id: string): Json {
        return require('../common/applications').get(id);
      },
      identity: function (socket: Json): Json {
        return require('../common/tls_client_certificates').identityOf(
          require('../common/revocation_status').fromSocket(socket));
      },
      relay: function (req: Json, res: Json, token: string): boolean {
        return require('../common/cell_placement').relayByToken(req, res,
          token, 'ext-authz:token');
      },
      claim: function (options: Json): Promise<Json> {
        return require('../cluster/cluster_claims').claim(options);
      },
      held: function (): Json {
        return require('../common/agent_held_calls');
      },
      delegation: function (id: string): Json {
        const read = require('../common/agent_delegations').read(id);
        return read && read.ok === true ? read.relationship : null;
      },
      personOf: function (id: string): string {
        return String(require('../oauth-oidc/agent_renewal').root(id) || '');
      },
      decide: function (evaluation: Json, caller: Json): Json {
        return require('./agent_decision').decide(evaluation, caller);
      }
    };
  }

  /**
   * Whether the door is open in this realm.
   *
   * @returns true when `authzen.extAuthz` is on and the AuthZEN API answers
   */
  enabled(): boolean {
    log.debug("Entering ExtAuthz.enabled().");
    const on = this.deps.config.value('authzen.extAuthz') === true &&
      this.deps.authzen().enabled() && !!this.deps.authzen().apiObject();
    log.debug("Leaving ExtAuthz.enabled(). " + on);
    return on;
  }

  /**
   * The realm a check with no realm in its path is for.
   *
   * @param req - the request, its client certificate settled
   * @returns the realm, or null for the default one
   */
  realmOf(req: Json): Json {
    log.debug("Entering ExtAuthz.realmOf().");
    const { realms } = this.deps;
    const own = req.socket && req.socket.stsRealmListener;
    let id = String(own || '');
    if (!id) {
      try {
        const named = this.deps.identity(req.socket);
        id = named && named.issuedHere ? String(named.realm || '') : '';
      } catch (e) {
        // The door refuses a certificate it cannot read.
        log.debug("Caught in ExtAuthz.realmOf(): " +
                  ((e && (e as Error).message) || e));
      }
    }
    const realm = id && id !== realms.DEFAULT_ID ? realms.get(id) : null;
    log.debug("Leaving ExtAuthz.realmOf(). " + (realm ? id : 'Default.'));
    return realm || null;
  }

  /**
   * Reads the bytes of a check, ahead of the service's body parsers.
   *
   * @param req - the request
   * @param res - the response
   * @param next - called once the bytes are on `rawBody`
   */
  intake(req: Json, res: Json, next: () => void): void {
    log.debug("Entering ExtAuthz.intake().");
    const self = this;
    if (!GRPC_TYPE.test(String(req.headers['content-type'] || ''))) {
      this.deps.errorCodes.mark(res, 'STS-AUTHZEN-0182');
      res.statusCode = HttpStatus.UNSUPPORTED_MEDIA_TYPE;
      res.setHeader('Cache-Control', 'no-store');
      res.end();
      req.resume();
      log.debug("Leaving ExtAuthz.intake(). Not gRPC.");
      return;
    }
    if (!this.enabled()) {
      this.fail(res, GRPC.UNIMPLEMENTED, 'STS-AUTHZEN-0183',
                'External authorization is turned off in this realm.');
      req.resume();
      log.debug("Leaving ExtAuthz.intake(). Off.");
      return;
    }
    const most = PREFIX +
      Number(this.deps.config.value('authzen.extAuthzMaxMessageBytes'));
    const tooLarge = function (): void {
      log.debug("Entering tooLarge().");
      self.fail(res, GRPC.RESOURCE_EXHAUSTED, 'STS-AUTHZEN-0184',
                'The message is larger than this realm takes.');
      req.resume();
      log.debug("Leaving tooLarge().");
    };
    if (Number(req.headers['content-length'] || 0) > most) {
      tooLarge();
      log.debug("Leaving ExtAuthz.intake(). Declared too large.");
      return;
    }
    const chunks: Buffer[] = [];
    // An event of a stream runs where the stream was made, and the realm is
    // ambient: without this a later check of one HTTP/2 connection would go
    // on in the default realm.
    const goOn = asyncHooks.AsyncResource.bind(next);
    let bytes = 0;
    req.on('data', function (chunk: Buffer): void {
      const before = bytes;
      bytes += chunk.length;
      if (bytes <= most) {
        chunks.push(chunk);
      } else if (before <= most) {
        chunks.length = 0;
        tooLarge();
      }
    });
    req.on('end', function (): void {
      if (bytes <= most) {
        // Not on `body`, which the debug log writes out: it holds a token.
        req.rawBody = Buffer.concat(chunks);
        req._body = true;
        goOn();
      }
    });
    log.debug("Leaving ExtAuthz.intake(). Reading.");
  }

  // The message coders, loaded once.
  private coder(): Json {
    log.debug("Entering ExtAuthz.coder().");
    if (!this.codec) {
      const definition: Json = loader.loadSync(PROTO, { keepCase: true,
        longs: String, defaults: true, oneofs: true });
      this.codec = definition[SERVICE].Check;
    }
    log.debug("Leaving ExtAuthz.coder().");
    return this.codec;
  }

  // The one message of a body, or null.
  private messageOf(body: Buffer): Json {
    log.debug("Entering ExtAuthz.messageOf().");
    let out: Json = null;
    // Outside the try: without it no message can be read, and that says
    // nothing about this one.
    const coder = this.coder();
    // A compressed message (flag 1) is not taken, and a second one neither.
    if (Buffer.isBuffer(body) && body.length >= PREFIX && body[0] === 0 &&
        body.readUInt32BE(1) === body.length - PREFIX) {
      try {
        out = coder.requestDeserialize(body.subarray(PREFIX));
      } catch (e) {
        log.debug("Caught in ExtAuthz.messageOf(): " +
                  ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving ExtAuthz.messageOf(). " + !!out);
    return out;
  }

  // Answers with a gRPC error and no message. It is about the gateway.
  // error-code: none — the helper's definition; each caller passes its code.
  private fail(res: Json, status: number, code: string, message: string):
      void {
    log.debug("Entering ExtAuthz.fail(). " + code);
    this.deps.errorCodes.mark(res, code);
    res.statusCode = HttpStatus.OK;
    res.setHeader('Content-Type', 'application/grpc');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('grpc-status', String(status));
    res.setHeader('grpc-message', encodeURIComponent(message)
      .replace(/%20/g, ' '));
    res.end();
    log.debug("Leaving ExtAuthz.fail().");
  }

  // Answers with one CheckResponse.
  private send(res: Json, answer: Json): void {
    log.debug("Entering ExtAuthz.send().");
    this.write(res, this.coder().responseSerialize(answer));
    log.debug("Leaving ExtAuthz.send().");
  }

  // Writes one encoded CheckResponse.
  private write(res: Json, message: Buffer): void {
    log.debug("Entering ExtAuthz.write().");
    const prefix = Buffer.alloc(PREFIX);
    prefix.writeUInt32BE(message.length, 1);
    res.statusCode = HttpStatus.OK;
    res.setHeader('Content-Type', 'application/grpc');
    res.setHeader('Cache-Control', 'no-store');
    // HTTP/1.1 has trailers only in a chunked answer. That is a worker's, to
    // the front process.
    if (Number(res.req && res.req.httpVersionMajor) < 2) {
      res.setHeader('Transfer-Encoding', 'chunked');
    }
    res.addTrailers({ 'grpc-status': String(GRPC.OK) });
    res.end(Buffer.concat([prefix, message]));
    log.debug("Leaving ExtAuthz.write().");
  }

  /**
   * Answers a check that met a fault: 503, by whatever still works.
   *
   * @param res - the response
   * @param e - what was thrown
   * @param who - the caller, where it was admitted
   */
  fault(res: Json, e: unknown, who: string): void {
    log.debug("Entering ExtAuthz.fault().");
    log.error(this.deps.errorCodes.tag('STS-AUTHZEN-0197') + 'authzen: a ' +
              'gateway\'s check could not be answered: ' +
              ((e && (e as Error).message) || e));
    try {
      this.deps.audit.audit({ action: 'authzen.decision', actor: who,
        protocol: 'AuthZEN', errorCode: 'STS-AUTHZEN-0197',
        summary: 'POST ' + CHECK_PATH + ' answered no: a fault.' });
    } catch (again) {
      // The line above has it.
      log.debug("Caught in ExtAuthz.fault(): " +
                ((again && (again as Error).message) || again));
    }
    if (res.headersSent) {
      // Half an answer is none: the gateway's call fails.
      if (!res.writableEnded) {
        res.destroy();
      }
      log.debug("Leaving ExtAuthz.fault(). It was being answered.");
      return;
    }
    try {
      this.deny(res, { said: 'temporarily_unavailable' });
    } catch (again) {
      log.debug("Caught in ExtAuthz.fault(): " +
                ((again && (again as Error).message) || again));
      try {
        this.write(res, LAST);
      } catch (last) {
        // Nothing can be written. A call that is cut off has an end, too.
        log.debug("Caught in ExtAuthz.fault(): " +
                  ((last && (last as Error).message) || last));
        res.destroy();
      }
    }
    log.debug("Leaving ExtAuthz.fault().");
  }

  // Answers no.
  private deny(res: Json, denial: Denial): void {
    log.debug("Entering ExtAuthz.deny(). " + denial.said);
    const said = denial.said;
    if (denial.waits) {
      // A result, and not an error: HTTP's status is that of one.
      this.send(res, { status: { code: GRPC.PERMISSION_DENIED, message: said },
        denied_response: { status: { code: HttpStatus.OK }, headers: [
          { header: { key: 'content-type', value: 'application/json' } },
          { header: { key: 'cache-control', value: 'no-store' } }],
        body: JSON.stringify({ jsonrpc: '2.0', id: denial.waits.id,
          result: { resultType: WAITS, requestState: denial.waits.state } }) }
      });
      log.debug("Leaving ExtAuthz.deny(). It waits.");
      return;
    }
    const status = said === 'token_required' || said === 'invalid_token'
      ? HttpStatus.UNAUTHORIZED
      : (said === 'temporarily_unavailable' ? HttpStatus.SERVICE_UNAVAILABLE
        : (said === 'too_many_requests' ? HttpStatus.TOO_MANY_REQUESTS
          : HttpStatus.FORBIDDEN));
    const headers = [['content-type', 'application/json'],
                     ['cache-control', 'no-store']];
    if (status === HttpStatus.UNAUTHORIZED) {
      headers.push(['www-authenticate', said === 'invalid_token'
        ? 'Bearer error="invalid_token"' : 'Bearer']);
    }
    if (denial.retryAfter) {
      headers.push(['retry-after', denial.retryAfter]);
    }
    const body: Json = { error: said, message: SAID[said] +
      (said === 'request_refused'
        ? (denial.tell ? ': ' + denial.why : '') + '.' : '') };
    if (denial.approval) {
      body.approval = { actions: [denial.approval.action],
                        identifier: denial.approval.resource };
    }
    this.send(res, {
      status: { code: status === HttpStatus.SERVICE_UNAVAILABLE
        ? GRPC.UNAVAILABLE : (status === HttpStatus.UNAUTHORIZED
          ? GRPC.UNAUTHENTICATED
          : (status === HttpStatus.TOO_MANY_REQUESTS
            ? GRPC.RESOURCE_EXHAUSTED : GRPC.PERMISSION_DENIED)),
      message: said },
      denied_response: { status: { code: status },
        headers: headers.map(function (one) {
          return { header: { key: one[0], value: one[1] } };
        }), body: JSON.stringify(body) } });
    log.debug("Leaving ExtAuthz.deny().");
  }

  // The caller, authenticated and admitted at the AuthZEN door, or null when
  // it was answered: a caller that may not ask with a gRPC error, and one that
  // could not be admitted now with a denial, or a gateway that lets requests
  // through when it cannot ask would let them through for as long. That door
  // writes its refusal on a response, so it is given one to write on.
  private callerOf(req: Json, res: Json): Json {
    log.debug("Entering ExtAuthz.callerOf().");
    const { errorCodes } = this.deps;
    const written: Json = { statusCode: HttpStatus.OK, locals: {} };
    let retryAfter = '';
    ['type', 'send'].forEach(function (name) {
      written[name] = function (): Json {
        return written;
      };
    });
    written.set = written.setHeader = function (name: unknown,
        value: unknown): Json {
      retryAfter = String(name).toLowerCase() === 'retry-after' &&
        /^\d{1,9}$/.test(String(value)) ? String(value) : retryAfter;
      return written;
    };
    written.status = function (status: number): Json {
      written.statusCode = status;
      return written;
    };
    const caller = this.deps.authzen().admit(req, written);
    if (!caller) {
      const status = written.statusCode;
      const code = String(errorCodes.codeOf(written) || 'STS-AUTHZEN-0024');
      if (status === HttpStatus.UNAUTHORIZED ||
          status === HttpStatus.FORBIDDEN) {
        // error-code: none — the AuthZEN door's own code, marked there.
        this.fail(res, status === HttpStatus.UNAUTHORIZED
          ? GRPC.UNAUTHENTICATED : GRPC.PERMISSION_DENIED, code,
        'This caller may not ask for decisions in this realm.');
      } else {
        // error-code: none — as above.
        errorCodes.mark(res, code);
        this.deny(res, { retryAfter: retryAfter,
          said: status === HttpStatus.TOO_MANY_REQUESTS
            ? 'too_many_requests' : 'temporarily_unavailable' });
      }
    }
    log.debug("Leaving ExtAuthz.callerOf(). " + !!caller);
    return caller;
  }

  /**
   * Answers one check.
   *
   * @param req - the request, its bytes read by `intake()`
   * @param res - the response
   */
  async check(req: Json, res: Json): Promise<void> {
    log.debug("Entering ExtAuthz.check().");
    let caller: Json = null;
    try {
      caller = this.callerOf(req, res);
      if (caller) {
        await this.answer(req, res, caller);
      }
    } catch (e) {
      log.debug("Caught in ExtAuthz.check(): " +
                ((e && (e as Error).message) || e));
      this.fault(res, e, caller ? caller.name : '');
    }
    log.debug("Leaving ExtAuthz.check(). " + !!caller);
  }

  // Answers a check of a caller that may ask.
  private async answer(req: Json, res: Json, caller: Json): Promise<void> {
    log.debug("Entering ExtAuthz.answer().");
    const message = this.messageOf(req.rawBody);
    const attributes = message && message.attributes;
    const http = attributes && attributes.request && attributes.request.http;
    if (!http) {
      this.fail(res, GRPC.INVALID_ARGUMENT, 'STS-AUTHZEN-0185',
                'This is not one uncompressed CheckRequest about an HTTP ' +
                'request.');
      log.debug("Leaving ExtAuthz.answer(). No request.");
      return;
    }
    const read = ExtAuthzRequest.read(http);
    // The realm's registers about a token are where it was minted.
    if (!read.why && this.deps.relay(req, res,
        ExtAuthzToken.presented(read.headers as Json).token)) {
      log.debug("Leaving ExtAuthz.answer(). Another cell's.");
      return;
    }
    const extensions = attributes.context_extensions || {};
    const scoped = this.deps.scopedTo(caller,
                                      String(extensions.application || ''));
    if (!scoped.application) {
      // error-code: none — the scope check's own code, handed on.
      this.fail(res, GRPC.PERMISSION_DENIED, String(scoped.code),
                'This caller may not ask about that application, or has to ' +
                'name one in context_extensions.application.');
      log.debug("Leaving ExtAuthz.answer(). No application.");
      return;
    }
    const sent = String((read.headers || {})['x-request-id'] || '');
    const id = REQUEST_ID.test(sent) ? sent : '';
    const denial: Denial | null = read.why
      ? { said: 'request_refused', code: 'STS-AUTHZEN-0192',
          why: read.why, tell: true }
      : await this.judge(req, attributes, http, read, caller,
                         scoped.application, id);
    if (denial && denial.code) {
      this.deps.audit.audit({ action: 'authzen.decision',
        actor: caller.name, protocol: 'AuthZEN', errorCode: denial.code,
        summary: 'POST ' + CHECK_PATH + ' answered no before a policy was ' +
          'asked, or in spite of it: ' + denial.why + '; application "' +
          scoped.application + '"' + (id ? ', request ' + id : '') + '.' });
    }
    if (denial) {
      this.deny(res, denial);
    } else {
      // Nothing is added to the request and nothing is taken from it.
      this.send(res, { status: { code: GRPC.OK }, ok_response: {} });
    }
    log.debug("Leaving ExtAuthz.answer(). " + !denial);
  }

  // The question the request is, asked: null for a yes.
  private async judge(req: Json, attributes: Json, http: Json, read: Json,
      caller: Json, application: string, id: string):
      Promise<Denial | null> {
    log.debug("Entering ExtAuthz.judge().");
    const entry = this.deps.application(application);
    const held = ExtAuthzRules.listOf(entry && entry.fields
      ? entry.fields.appExtAuthzRule : null);
    if (!entry || held.problems.length) {
      log.debug("Leaving ExtAuthz.judge(). No rules to read.");
      return { said: 'temporarily_unavailable', code: 'STS-AUTHZEN-0193',
        why: entry ? 'a gateway rule of the application cannot be used'
          : 'the application\'s entry could not be read' };
    }
    const asker = await this.deps.token.read(req, http, read,
      ExtAuthz.certificateOf(attributes.source), entry, String(
        (((attributes.source || {}).address || {}).socket_address || {})
          .address || ''));
    if (asker.refused) {
      log.debug("Leaving ExtAuthz.judge(). The token.");
      return { said: asker.refused === 'none' ? 'token_required'
        : (asker.refused === 'token' ? 'invalid_token'
          : 'temporarily_unavailable'), code: asker.code, why: asker.why };
    }
    const asked: Json = { path: read.path, method: read.method };
    const body = ExtAuthzRules.readsBody(held.rules, asked)
      ? ExtAuthzRequest.message(http, read.headers) : {};
    if (body.message) {
      asked.rpc = body.message.method;
      asked.tool = body.message.tool;
    }
    if (body.why || (asked.tool && !ExtAuthzRules.TOOL.test(asked.tool))) {
      log.debug("Leaving ExtAuthz.judge(). The body.");
      return { said: 'request_refused', code: 'STS-AUTHZEN-0192', tell: true,
               why: body.why || 'a tool whose name is not a plain one' };
    }
    const named = ExtAuthzRules.named(held.rules, asked);
    if (!named.rule || (read.query && !named.rule.query)) {
      log.debug("Leaving ExtAuthz.judge(). No question.");
      // A tool that nothing is known of is refused as one the policy refuses,
      // or an agent could learn which tools there are that it is not shown.
      // The audit row has the reason.
      return { said: asked.tool ? 'access_denied' : 'request_refused',
        code: 'STS-AUTHZEN-0194', tell: !asked.tool,
        why: named.rule ? 'a query, where the rule allows none'
          : (named.why === 'case' ? 'letter case that is not the rule\'s'
            : 'no gateway rule is for it') };
    }
    const out = await this.ask(named.rule.action, named.rule.type,
      String(named.id), asker, caller, application, id,
      body.message && asked.tool ? body.message : null);
    log.debug("Leaving ExtAuthz.judge(). " + !out);
    return out;
  }

  // Asks AuthZEN, and reads its answer: null for a yes.
  private async ask(action: string, type: string, resource: string,
      asker: Json, caller: Json, application: string, id: string,
      message: Json): Promise<Denial | null> {
    log.debug("Entering ExtAuthz.ask().");
    const context: Json = { application: application,
                            supported_obligations: ['custom'] };
    if (asker.agent) {
      context.sts_agent = asker.agent;
    }
    const result = await this.deps.authzen().evaluateInside({
      subject: asker.subject, action: { name: action },
      resource: { type: type, id: resource }, context: context },
    caller, id, 'POST ' + CHECK_PATH);
    if (result.error) {
      log.debug("Leaving ExtAuthz.ask(). " + result.code);
      return result.error.status >= HttpStatus.INTERNAL_SERVER_ERROR
        ? { said: 'temporarily_unavailable' }
        : { said: 'access_denied', code: result.code,
            why: 'AuthZEN did not take the question' };
    }
    if (result.undecided) {
      log.debug("Leaving ExtAuthz.ask(). Undecided.");
      return { said: 'temporarily_unavailable' };
    }
    // Without the arguments of a call, what a person approves cannot be held
    // to what is sent.
    const incomparable: Denial = { said: 'access_denied',
      code: 'STS-AUTHZEN-0198', why: 'an approval, where the rule is not for ' +
        'tools/call and its arguments cannot be compared' };
    const handed = ((result.context || {}).obligations || [])
      .map(function (one: Json): string {
        return String((one.properties || {}).xacml_obligation || one.type);
      });
    if (result.decision !== true) {
      log.debug("Leaving ExtAuthz.ask(). No.");
      if (handed.indexOf(APPROVAL) < 0) {
        return { said: 'access_denied' };
      }
      if (!message) {
        return incomparable;
      }
      const held = this.canWait(asker, message)
        ? await this.wait(action, type, resource, asker, caller, message)
        : { denial: { said: 'approval_required' as Said,
                      approval: { action: action, resource: resource } } };
      // Approved, and spent on this call. The policies are asked again, and
      // now they are told of it. A second no is a no.
      return held.denial || this.ask(action, type, resource, held.asker,
                                     caller, application, id, message);
    }
    // A yes with something to carry out, which no gateway is told by this
    // protocol: it is not one.
    if (handed.length) {
      log.debug("Leaving ExtAuthz.ask(). An obligation.");
      return { said: 'access_denied', code: 'STS-AUTHZEN-0195',
        why: 'the yes had an obligation that this protocol cannot hand on' };
    }
    const transaction = (asker.agent || {}).transaction;
    const about = !!transaction && [].concat(transaction.actions)
      .map(String).indexOf(action) >= 0 && transaction.identifier === resource;
    const args = message && message.args;
    const out = !about ? null : (asker.approval && !args ? incomparable
      : await this.once(transaction, asker, args));
    log.debug("Leaving ExtAuthz.ask(). " + !out);
    return out;
  }

  // Whether a call can wait for a person here: the realm lets it, its client
  // knows the answer, and it is an agent's that names no transaction itself.
  private canWait(asker: Json, message: Json): boolean {
    log.debug("Entering ExtAuthz.canWait().");
    const agent = asker.agent || {};
    const out = !!message && message.id !== null &&
      message.version === WAITS_IN && !agent.transaction &&
      !!agent.delegation && !!agent.session &&
      this.deps.config.value('authzen.extAuthzHoldCalls') === true;
    log.debug("Leaving ExtAuthz.canWait(). " + out);
    return out;
  }

  // Asks a person about a call, or spends what they approved: who asks, with
  // the transaction that was approved, or the denial.
  private async wait(action: string, type: string, resource: string,
      asker: Json, caller: Json, message: Json):
      Promise<{ asker?: Json, denial?: Denial }> {
    log.debug("Entering ExtAuthz.wait().");
    const self = this;
    const relationship = this.deps.delegation(asker.agent.delegation);
    const named = Object.assign({}, asker.agent, {
      scopes: String(asker.claims.scope || '').split(' ').filter(Boolean),
      audiences: [].concat(asker.claims.aud || []).map(String) });
    // What the agent's own rules say, with the transaction that is looked at.
    const about = function (transaction?: Json): Json {
      return self.deps.decide({ subject: asker.subject,
        action: { name: action }, resource: { type: type, id: resource },
        agent: transaction ? Object.assign({}, named,
          { transaction: ExtAuthz.detailOf(transaction) }) : named }, caller);
    };
    const facts = (about() || {}).facts || {};
    const asked: Json = { agentId: asker.subject.id,
      relationshipId: named.delegation, sessionId: named.session,
      scopes: named.scopes, audiences: named.audiences,
      transaction: ExtAuthzRequest.transactionOf(action, resource,
                                                 message.args),
      approval: relationship && ['ciba', 'webauthn'].indexOf(
        relationship.approval) >= 0 ? relationship.approval : 'ciba',
      subject: this.deps.personOf(named.delegation),
      risk: String(facts.risk || '') };
    // Asked at the spend, which can be an hour after the first call. A no
    // that lacks the approval alone is none here: what is spent supplies it,
    // and the policies are asked once more with it.
    asked.refusal = function (transaction: Json): Json {
      const now = about(transaction);
      return now && (now.verdict.permit === true || now.approval) ? null
        : self.deps.errorCodes.mark({ ok: false, error: 'access_denied',
          errors: [SAID.access_denied] }, String((now && now.verdict.code) ||
                                                 'STS-AGENT-0921'));
    };
    const out = await this.deps.held().settle(asked,
      accessRequests.canonical(message.args), message.state);
    log.debug("Leaving ExtAuthz.wait(). " + out.ok);
    if (out.ok === true) {
      // With the approval itself, by which the one call is claimed.
      return { asker: this.deps.token.approved(Object.assign({}, asker,
        { agent: Object.assign(named, { transaction:
          ExtAuthz.detailOf(out.transaction) }) })) };
    }
    return { denial: out.state
      ? { said: WAITS, waits: { id: message.id, state: out.state } }
      : { said: out.unknown ? 'temporarily_unavailable' : 'not_approved',
          code: out.code, why: 'a call that a person has to approve was ' +
            'not' } };
  }

  // A transaction as a token's authorization_details has it.
  private static detailOf(transaction: Json): Json {
    log.debug("Entering ExtAuthz.detailOf().");
    log.debug("Leaving ExtAuthz.detailOf().");
    return Object.assign({ type: 'agent_transaction' }, transaction);
  }

  // Holds an approved transaction to the call it was approved for, once.
  private async once(transaction: Json, asker: Json, args: Json):
      Promise<Denial | null> {
    log.debug("Entering ExtAuthz.once().");
    if (args && !ExtAuthzRequest.isApproved(transaction, args)) {
      log.debug("Leaving ExtAuthz.once(). Another call.");
      return { said: 'access_denied', code: 'STS-AUTHZEN-0196',
               why: 'the arguments are not what the person approved' };
    }
    // For as long as either the token or the approval is good. Another token
    // may name the transaction once this one has run out.
    const until = Math.max(Number(asker.claims.exp) * 1000,
                           asker.approval ? asker.approval.goodUntil : 0);
    const claimed = await this.deps.claim({ scope: ExtAuthz.CALL_SCOPE,
      // One approval is one call, whatever each token on it says of the
      // agent and its session. Without one there is only what the token says,
      // the agent as well: it chooses its own transaction ids, and a token may
      // name no delegation and no session.
      value: JSON.stringify(asker.approval ? ['approval', asker.approval.id]
        : [asker.subject.id, asker.agent.delegation, asker.agent.session,
           transaction.transaction_id]),
      ttlMs: until - Date.now() +
        AuthzenProperties.EXT_AUTHZ_CLAIM_SLACK_S * 1000 });
    log.debug("Leaving ExtAuthz.once(). " + claimed.ok);
    return claimed.ok === true ? null : (claimed.reason === 'used'
      ? { said: 'access_denied', code: 'STS-AUTHZEN-0196',
          why: 'the approved call was already made' }
      : { said: 'temporarily_unavailable', code: 'STS-AUTHZEN-0197',
          why: 'whether the approved call was already made could not be ' +
            'read' });
  }

  // The certificate the gateway says its client showed, or ''.
  private static certificateOf(source: Json): string {
    log.debug("Entering ExtAuthz.certificateOf().");
    let out = '';
    try {
      out = decodeURIComponent(String((source || {}).certificate || ''));
    } catch (e) {
      log.debug("Caught in ExtAuthz.certificateOf(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving ExtAuthz.certificateOf(). " + !!out);
    return out;
  }

  /**
   * Registers the route.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    log.debug("Entering ExtAuthz.registerRoutes().");
    const self = this;
    app.post(CHECK_PATH, function (req: Json, res: Json): Promise<void> {
      return self.check(req, res);
    });
    // What fails on the way to the check, in its reading or in what every
    // request passes. No Entering/Leaving pair: every fault passes it.
    app.use(function extAuthzFault(e: unknown, req: Json, res: Json,
                                   next: (e: unknown) => void): void {
      if (req.path === CHECK_PATH) {
        self.fault(res, e, '');
      } else {
        next(e);
      }
    });
    log.debug("Leaving ExtAuthz.registerRoutes().");
  }
}

const slot = new InstanceSlot<ExtAuthz>(
  'authzen/ext_authz',
  () => new ExtAuthz(ExtAuthz.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * External authorization over AuthZEN, registered by
 * `common/protocol_stack.ts`.
 * @namespace
 */
export = {
  registerRoutes: (target: any): void => slot.get().registerRoutes(target),
  ExtAuthz: ExtAuthz,
  installInstance: (instance: ExtAuthz): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  CHECK_PATH: CHECK_PATH,
  enabled: slot.forward('enabled'),
  intake: slot.forward('intake'),
  realmOf: slot.forward('realmOf')
};
