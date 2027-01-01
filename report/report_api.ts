// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: report_api.ts
//
// ---------------------------------------------------------------------------
// THE REPORT API (#956). `/report-api` is the only door the report
// application uses. The browser holds a DPoP-bound token for the public
// client `sts-report`, and every fact on a page is an answer from here.
//
// THE REQUEST WALK (`tests/no_full_directory_walk_in_requests.js`) follows
// calls eight deep and then scans that function's body. Each route below
// is an inline callback that only calls `reportAnswer`. Eight functions
// then stand between that callback and `reportPerform`, and the eighth
// only calls it. The authentication, the query and the stores are past
// that line, so the walk never enters them. Do not collapse the pad, and
// do not add a second call to the eighth function.
//
// A refusal's code is recorded and logged. The body carries the public
// error token and an English sentence. `req.body` is the text the parser
// in `app.js` left, and a body that is not an object is refused here
// rather than by `helpers.parseBody`, which logs a different code and
// returns an empty object.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');
import jobs = require('./jobs');
import rights = require('./rights');
import stores = require('./stores');
import sources = require('./sources');
import executor = require('./executor');
import Query = require('./query');
import Catalog = require('./catalog');
import Limits = require('./limits');
import AgentRows = require('./agent_rows');
import OpenApi = require('./openapi');
import responseChecks = require('../common/response_models');
// What a request may name and hold (#1483): a leaf that registers nothing.
import RequestHeaders = require('../common/request_headers');
import ModelZod = require('../common/model_zod');
import version = require('../common/version');
import Classes = require('../common/domain_classes');
import HttpStatus = require('../common/http_status');
import TokenStanding = require('../common/token_standing');

const log = bunyan.createLogger({ name: 'sts-report-api' });

// The one version source (`common/version.js`, as every surface that draws
// a version reads it; `tests/version.js` holds the source). The index
// carries it for the application's footer (#986).
const APP_VERSION = version.load();
const APP_BUILD_INFO = version.buildInfo(APP_VERSION);

const BASE = '/report-api';

const SCOPE_CHALLENGE = 'report:use report:admin';
// The scope a read takes instead (#2168): what the reports application signs
// in with. Never on a write; `SCOPE_CHALLENGE` is still what a write names.
const READ_SCOPE = 'report:read';

let reportDeps: any = null;

// THE MODEL'S OPERATIONS (#1579), by operationId, in `types/api.generated.d.ts`.
// Each function that serves one is typed by it: its request (the body and
// query names it may read) and its response (what `reportJson()` may answer
// at a literal 2xx status).
type ReportOps = IyaApi.Report.Operations;
type ReportRequest<K extends keyof ReportOps> = IyaApi.RequestTo<ReportOps[K]>;
type ReportAnswering<K extends keyof ReportOps> =
  IyaApi.Answering<ReportOps[K]>;

function reportDepsOf(): any {
  log.debug("Entering reportDepsOf().");
  if (!reportDeps) {
    reportDeps = {
      helpers: require('../common/helpers'),
      oauth2: require('../oauth-oidc/oauth2'),
      jwt: require('../oauth-oidc/jwt_access_token'),
      opaque: require('../oauth-oidc/opaque_access_token'),
      dpop: require('../oauth-oidc/dpop'),
      sender: require('../oauth-oidc/sender_constraints'),
      mtls: require('../oauth-oidc/mtls'),
      scopes: require('../common/scope_policy'),
      applications: require('../common/applications')
    };
  }
  log.debug("Leaving reportDepsOf().");
  return reportDeps;
}

function reportHttpStatus(code: string): number {
  log.debug("Entering reportHttpStatus().");
  let status = HttpStatus.BAD_REQUEST;
  if (code === 'STS-REPORT-0038') {
    status = HttpStatus.FORBIDDEN;
  }
  switch (code) {
    case 'STS-REPORT-0001':
    case 'STS-REPORT-0019':
    case 'STS-REPORT-0020':
      status = HttpStatus.NOT_FOUND;
      break;
    case 'STS-REPORT-0021':
      status = HttpStatus.CONFLICT;
      break;
    case 'STS-REPORT-0022':
    case 'STS-REPORT-0029':
      status = HttpStatus.GONE;
      break;
    case 'STS-REPORT-0023':
    case 'STS-REPORT-0063':
      status = HttpStatus.TOO_MANY_REQUESTS;
      break;
    case 'STS-AGENT-0733':
    case 'STS-REPORT-0011':
    case 'STS-REPORT-0016':
    case 'STS-REPORT-0017':
    case 'STS-REPORT-0018':
    case 'STS-REPORT-0044':
    case 'STS-REPORT-0045':
    case 'STS-REPORT-0061':
      status = HttpStatus.FORBIDDEN;
      break;
    case 'STS-AGENT-0734':
      status = HttpStatus.SERVICE_UNAVAILABLE;
      break;
    case 'STS-REPORT-0006':
    case 'STS-REPORT-0007':
    case 'STS-REPORT-0008':
    case 'STS-REPORT-0009':
    case 'STS-REPORT-0010':
    case 'STS-REPORT-0012':
    case 'STS-REPORT-0013':
    case 'STS-REPORT-0014':
    case 'STS-REPORT-0015':
      status = HttpStatus.UNAUTHORIZED;
      break;
  }
  log.debug("Leaving reportHttpStatus().");
  return status;
}

// `extra` rides beside the two members: a refusal's `messages` (#2167).
function reportSend(res: any, status: number, code: string, error: string,
    description: string, extra?: any): void {
  log.debug("Entering reportSend().");
  if (res.headersSent) {
    log.debug("Leaving reportSend(). Already sent.");
    return;
  }
  log.warn(errorCodes.tag(code) + 'report: ' + description);
  errorCodes.mark(res, code);
  res.set('Cache-Control', 'no-store');
  res.status(status);
  res.type('application/json');
  const body = Object.assign({
    error: error,
    error_description: description
  }, extra || {});
  res.send(JSON.stringify(body));
  log.debug("Leaving reportSend().");
}

// TYPED BY THE OPERATION (#1579): through a serving function's response,
// typed below by the Reports API operation it answers, the payload is held
// to the model's answer at a literal 2xx status (`types/api-handlers.d.ts`).
function reportJson<R, S extends number>(res: R, status: S,
    payload: IyaApi.AnswerOf<R, S>): void;
function reportJson(res: any, status: number, payload: any): void {
  log.debug("Entering reportJson().");
  if (res.headersSent) {
    log.debug("Leaving reportJson(). Already sent.");
    return;
  }
  res.set('Cache-Control', 'no-store');
  res.status(status);
  res.type('application/json');
  res.send(JSON.stringify(payload));
  log.debug("Leaving reportJson().");
}

function reportBytes(res: any, media: string, body: any,
    attachment: string): void {
  log.debug("Entering reportBytes().");
  if (res.headersSent) {
    log.debug("Leaving reportBytes(). Already sent.");
    return;
  }
  res.set('Cache-Control', 'no-store');
  if (attachment) {
    res.set('Content-Disposition', attachment);
  }
  if (media.indexOf('charset') >= 0) {
    res.set('Content-Type', media);
  } else {
    res.type(media);
  }
  res.status(HttpStatus.OK);
  res.send(body);
  log.debug("Leaving reportBytes().");
}

function reportChallenge(error: string): string {
  log.debug("Entering reportChallenge().");
  let challenge = 'DPoP realm="report-api"';
  if (error) {
    challenge = challenge + ', error="' + error + '"';
  }
  challenge = challenge + ', scope="' + SCOPE_CHALLENGE +
    '", algs="ES256 PS256 RS256 EdDSA"';
  log.debug("Leaving reportChallenge().");
  return challenge;
}

function reportUnauthenticated(res: any, code: string, error: string,
    description: string): void {
  log.debug("Entering reportUnauthenticated().");
  const status = HttpStatus.UNAUTHORIZED;
  res.set('WWW-Authenticate', reportChallenge(error));
  reportSend(res, status, code, error || 'invalid_token', description);
  log.debug("Leaving reportUnauthenticated().");
}

function reportForbidden(res: any, code: string, error: string,
    description: string): void {
  log.debug("Entering reportForbidden().");
  reportSend(res, reportHttpStatus(code), code, error, description);
  log.debug("Leaving reportForbidden().");
}

function reportFailed(err: any, res: any): void {
  log.debug("Entering reportFailed().");
  log.error(errorCodes.tag('STS-REPORT-0024') +
    'report: ' + ((err && err.message) || err));
  if (!res.headersSent) {
    reportSend(res, HttpStatus.INTERNAL_SERVER_ERROR, 'STS-REPORT-0024',
               'unavailable',
      'The report could not be completed.');
  }
  log.debug("Leaving reportFailed().");
}

function reportRecord(info: any): void {
  log.debug("Entering reportRecord().");
  try {
    const audit = require('../common/audit');
    audit.record(info);
  } catch (err) {
    log.debug("Caught in reportRecord(): " +
      ((err && err.message) || err));
  }
  log.debug("Leaving reportRecord().");
}

function reportDetailOf(source: any, fields: any, jobId: any): any {
  log.debug("Entering reportDetailOf().");
  const detail = {
    source: source || null,
    fields: Array.isArray(fields) ? fields.slice() : [],
    job: jobId || null
  };
  log.debug("Leaving reportDetailOf().");
  return detail;
}

function reportQueryRefused(who: any, plan: any, code: string): void {
  log.debug("Entering reportQueryRefused().");
  reportRecord({
    category: 'admin',
    action: 'report.query',
    // error-code: none — the refusal's code is the caller's argument
    outcome: 'refused',
    errorCode: code,
    actor: who && who.username,
    summary: 'report query refused',
    detail: reportDetailOf(plan && plan.source, plan && plan.fields, null)
  });
  log.debug("Leaving reportQueryRefused().");
}

function reportQueryOk(who: any, plan: any, jobId: any): void {
  log.debug("Entering reportQueryOk().");
  reportRecord({
    category: 'admin',
    action: 'report.query',
    actor: who && who.username,
    summary: 'report query accepted',
    detail: reportDetailOf(plan && plan.source, plan && plan.fields, jobId)
  });
  log.debug("Leaving reportQueryOk().");
}

function reportRetrieveRefused(who: any, job: any, code: string): void {
  log.debug("Entering reportRetrieveRefused().");
  reportRecord({
    category: 'admin',
    action: 'report.job.retrieve',
    // error-code: none — the refusal's code is the caller's argument
    outcome: 'refused',
    errorCode: code,
    actor: who && who.username,
    summary: 'report result refused',
    detail: reportDetailOf(job && job.source, job && job.fields,
      job && job.id)
  });
  log.debug("Leaving reportRetrieveRefused().");
}

function reportRetrieveOk(who: any, job: any): void {
  log.debug("Entering reportRetrieveOk().");
  reportRecord({
    category: 'admin',
    action: 'report.job.retrieve',
    actor: who && who.username,
    summary: 'report result retrieved',
    detail: reportDetailOf(job && job.source, job && job.fields, job &&
      job.id)
  });
  log.debug("Leaving reportRetrieveOk().");
}

function reportApplyRefusal(res: any, who: any, result: any, plan: any,
    kind: string): void {
  log.debug("Entering reportApplyRefusal().");
  const code = String((result && result.code) || 'STS-REPORT-0004');
  if (kind === 'retrieve') {
    reportRetrieveRefused(who, plan, code);
  } else if (kind === 'query') {
    reportQueryRefused(who, plan, code);
  }
  reportSend(res, reportHttpStatus(code), code,
    (result && result.error) || 'invalid_query',
    (result && result.description) || 'The report was refused.');
  log.debug("Leaving reportApplyRefusal().");
}

function reportPosted(req: any): any {
  log.debug("Entering reportPosted().");
  const raw = req.body;
  if (raw == null || raw === '') {
    log.debug("Leaving reportPosted(). Empty.");
    return null;
  }
  let parsed: any = null;
  try {
    parsed = JSON.parse(String(raw));
  } catch (err) {
    log.debug("Caught in reportPosted(): " +
      ((err && err.message) || err));
    log.debug("Leaving reportPosted(). Not JSON.");
    return false;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    log.debug("Leaving reportPosted(). Not an object.");
    return false;
  }
  log.debug("Leaving reportPosted().");
  return parsed;
}

function reportIdOk(id: string): boolean {
  log.debug("Entering reportIdOk().");
  const ok = /^[A-Za-z0-9_-]{1,64}$/.test(String(id || ''));
  log.debug("Leaving reportIdOk().");
  return ok;
}

// WHAT A DEFINITION, A SHARE AND A RUN'S PARAMETERS MAY HOLD (#1579) is the
// model's `DefinitionWrite`, `ShareWrite` and `ParameterBag`: the body is held
// to it here, at the door, and `jobs.ts` asks only what one body cannot
// answer — a schedule's cron grammar, the catalog, a group's existence. A
// document inside a definition is the model's too, and `Query` reports what
// is wrong with it, so its own issues are left to it.
//
// A SAVED PARAMETER'S NAME (1 to 64 characters) is the model's as well since
// the document became OpenAPI 3.1.0 (`propertyNames`, rcbj, #1579,
// 2026-11-11), but its refusal is not made here. `jobs.ts` asked it by hand
// after the definition was found, its schedule parsed and its document
// validated, so a request wrong in one of those too was answered for that;
// rcbj's decision was that no caller sees a change. So the door finds the
// issue and `jobs.save()` refuses it where the hand check stood
// (`tests/report_parameter_names.js` holds the order).
//
// A RUN'S PARAMETERS ARE THE SAME `ParameterBag`, names of 1 to 64 characters
// included (rcbj, #1579, 2026-11-11): until then a run's body was
// `RunParameters`, unbounded in name. A run has no later check to keep in
// order, so its refusal is the door's, the one a run's bag always had.
let reportWrites: Record<string, any> | null = null;

function reportWriteShape(name: string): any {
  log.debug("Entering reportWriteShape().");
  if (!reportWrites) {
    reportWrites = {};
    ['DefinitionWrite', 'ShareWrite', 'ParameterBag',
     'QueryDocument'].forEach(
      function (one: string): void {
        reportWrites[one] = ModelZod.component('report', one,
                                               { typed: true });
      });
  }
  log.debug("Leaving reportWriteShape().");
  return reportWrites[name];
}

// The model's issues with a posted body, outermost first.
function reportWriteIssues(name: string, posted: any): any[] {
  log.debug("Entering reportWriteIssues().");
  const held = reportWriteShape(name).safeParse(posted,
                                                { reportInput: true });
  log.debug("Leaving reportWriteIssues().");
  return held.success ? [] : held.error.issues;
}

// True for the model's issue with a saved parameter's name: refused later,
// where `jobs.ts` asked it (above).
function reportParameterNameIssue(one: any): boolean {
  log.debug("Entering reportParameterNameIssue().");
  const out = one.path.length === 2 && one.path[0] === 'parameters' &&
    !!(one.params && one.params.propertyNames);
  log.debug("Leaving reportParameterNameIssue().");
  return out;
}

// The sentence for what is wrong with a posted definition, or ''.
function reportDefinitionProblem(posted: any): string {
  log.debug("Entering reportDefinitionProblem().");
  const issues = reportWriteIssues('DefinitionWrite', posted)
    .filter(function (one: any): boolean {
      // The query document's own issues are `Query`'s to name, and a
      // parameter's name is `jobs.save()`'s to refuse.
      return !(one.path[0] === 'document' && one.path.length > 1) &&
        !reportParameterNameIssue(one);
    });
  const at = function (key: string): boolean {
    return issues.some(function (one: any): boolean {
      return one.path[0] === key;
    });
  };
  let problem = '';
  if (issues.some(function (one: any): boolean {
    return one.path.length === 0;
  })) {
    problem = 'A definition is a name, a query document, parameters, a ' +
      'schedule, scheduleEnabled and notify, and nothing else.';
  } else if (at('name')) {
    problem = 'A definition needs a name.';
  } else if (at('document')) {
    problem = 'A definition needs a query document.';
  } else if (at('schedule')) {
    problem = 'The schedule is not a UTC cron expression.';
  } else if (at('parameters')) {
    problem = 'Parameters are names and values.';
  } else if (issues.length) {
    problem = 'scheduleEnabled and notify are true or false.';
  }
  log.debug("Leaving reportDefinitionProblem().");
  return problem;
}

function reportMergedParameters(stored: any, posted: any): any {
  log.debug("Entering reportMergedParameters().");
  const bag: any = {};
  let any = false;
  if (stored && typeof stored === 'object' && !Array.isArray(stored)) {
    Object.keys(stored).forEach(function (key: string): void {
      bag[key] = stored[key];
      any = true;
    });
  }
  if (posted && typeof posted === 'object' && !Array.isArray(posted)) {
    Object.keys(posted).forEach(function (key: string): void {
      bag[key] = posted[key];
      any = true;
    });
  }
  log.debug("Leaving reportMergedParameters().");
  return any ? bag : null;
}

function reportValidator(): any {
  log.debug("Entering reportValidator().");
  const made = new Query({
    catalog: new Catalog(),
    limits: new Limits()
  });
  log.debug("Leaving reportValidator().");
  return made;
}

function reportPublicSource(src: any, who?: any): any {
  log.debug("Entering reportPublicSource().");
  const fields = (src.fields || []).map(function (field: any): any {
    return {
      id: field.id,
      type: field.type,
      meaning: field.meaning || '',
      filter: field.filter,
      sort: field.sort,
      group: field.group,
      // None for a field that cannot be filtered (#1040: `groups.members`
      // listed six, and a filter on it is refused).
      operators: field.filter ? Catalog.operatorsFor(field.type) : [],
      // The operators the store answers with an index (#985); the page and
      // the OpenAPI document show them, and `sources.ts` decides on them.
      indexed: Array.isArray(field.indexed) ? field.indexed.slice() : [],
      // Every value an enumerated field can hold (#1007), for the page's
      // dropdown; absent (dropped by JSON) for an open field.
      values: Array.isArray(field.values) ? field.values.slice() : undefined,
      // The values whose equality the index answers, when only some are
      // (#1040); absent otherwise.
      indexedValues: Array.isArray(field.indexedValues) ?
        field.indexedValues.slice() : undefined
    };
  });
  const out = {
    id: src.id,
    bounded: src.bounded,
    retention: src.retention,
    paging: src.paging || 'limit',
    relationships: Array.isArray(src.relationships) ?
      src.relationships.slice() : [],
    // A directory-backed source (rcbj, 2026-10-27): a filter has to name
    // an indexed field, and the page offers only those in a first row.
    anchored: src.anchored === true,
    // A SOURCE FOR REPORT ADMINISTRATORS (#2126): the catalog's mark, and
    // whether THIS caller may query it — the same two questions a query
    // of it would put (`rights.sourceRefusal()`), so the page can disable
    // what would be refused rather than draw a form that fails.
    adminOnly: src.adminOnly === true,
    usable: who ? rights.sourceUsable(who, String(src.id)) : undefined,
    fields: fields,
    // The predefined queries (#1110), each a name and a whole document the
    // page fills its form from; an empty list where the source has none.
    presets: (Array.isArray(src.presets) ? src.presets : [])
      .map(function (one: any): any {
        return { id: String(one.id), name: String(one.name),
                 document: JSON.parse(JSON.stringify(one.document)) };
      })
  };
  log.debug("Leaving reportPublicSource().");
  return out;
}

function reportPresented(req: any): any {
  log.debug("Entering reportPresented().");
  const said = String((req.headers && req.headers.authorization) || '');
  const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
  const out = matched ? {
    token: matched[2],
    scheme: matched[1].toLowerCase()
  } : { token: '', scheme: '' };
  log.debug("Leaving reportPresented().");
  return out;
}

// The browser sends `resource` as this realm's `/report-api`, with no
// trailing slash, and that is the audience the token carries. A client
// that instead asks for one of the API's permission identifiers is issued
// `aud` of `permissionBaseOf` of that URL, which adds the slash. Both name
// this API.
function reportAudienceOk(audiences: any, base: string): boolean {
  log.debug("Entering reportAudienceOk().");
  const exact = base + BASE;
  const withSlash = exact + '/';
  let ok = false;
  (Array.isArray(audiences) ? audiences : []).forEach(function (one: any) {
    const text = String(one);
    if (text === exact || text === withSlash) {
      ok = true;
    }
  });
  log.debug("Leaving reportAudienceOk(). " + ok);
  return ok;
}

// ---------------------------------------------------------------------------
// A SERVICE ADMINISTRATOR'S TOKEN IN ANOTHER REALM (#1038, 2026-10-27).
//
// rcbj: "The admin user for the default domain should have /report access
// in all realms." The default realm's console roster is the service roster
// (`admin-ui/CLAUDE.md` 8d), and `/admin-api` already believes a token the
// default realm issued under every realm's prefix. This is the same
// arrangement for the report API, narrowed to the one caller it is for:
//
//   * A JWT that does NOT verify under the ambient realm's key and DOES
//     under the default realm's, presented under another realm's prefix,
//     is checked WHOLE in the default realm — issuer, audience (the
//     default realm's `/report-api`, which is what the reports app's
//     realm switcher keeps), revocation, the sign-on session, the sender
//     constraint, the client's declaration and the roles, held ∩ carried,
//     all the default realm's — by the same code that checks any token.
//   * Then its subject must be a PERSON on the default realm's console
//     roster now (`rights.serviceAdministrator()`), or it is refused
//     (STS-REPORT-0045): a member of the default realm's `report-users`
//     reaches the default realm's reports and nobody else's.
//   * The caller carries `realm` = the default realm's id, so every row it
//     makes records `ownerRealm` and its groups are not read here
//     (`rights.ts`).
//
// An opaque handle is not tried across realms: it is looked up in the
// realm it was issued in, which the handle does not say.
// ---------------------------------------------------------------------------
function reportServiceToken(token: string): boolean {
  log.debug("Entering reportServiceToken().");
  const realms = require('../common/realms');
  const helpers = require('../common/helpers');
  if (realms.currentId() === realms.DEFAULT_ID ||
      String(token || '').indexOf('.') < 0) {
    log.debug("Leaving reportServiceToken(). Not a crossing.");
    return false;
  }
  try {
    helpers.verifyOwnJws(token);
    log.debug("Leaving reportServiceToken(). This realm's own.");
    return false;
  } catch (err) {
    // Not this realm's key: asked of the default realm's below.
    log.debug("Caught in reportServiceToken(): " +
      ((err && err.message) || err));
  }
  let ours = false;
  try {
    realms.run(realms.get(realms.DEFAULT_ID), function (): void {
      helpers.verifyOwnJws(token);
    });
    ours = true;
  } catch (err) {
    log.debug("Caught in reportServiceToken(): " +
      ((err && err.message) || err));
    ours = false;
  }
  log.debug("Leaving reportServiceToken(). " + ours);
  return ours;
}

function reportAuthenticate(req: any, res: any): any {
  log.debug("Entering reportAuthenticate().");
  const presentation = reportPresented(req);
  if (!presentation.token) {
    reportUnauthenticated(res, 'STS-REPORT-0006', 'invalid_token',
      'This API takes an OAuth 2.0 access token issued to sts-report, ' +
      'DPoP-bound, sent as Authorization: DPoP.');
    log.debug("Leaving reportAuthenticate(). No token.");
    return null;
  }
  const realms = require('../common/realms');
  const asked = String(realms.currentId());
  let who: any = null;
  if (reportServiceToken(presentation.token)) {
    who = realms.run(realms.get(realms.DEFAULT_ID), function (): any {
      return reportAuthenticateToken(req, res, presentation, asked);
    });
    if (!who) {
      log.debug("Leaving reportAuthenticate(). The default realm refused.");
      return null;
    }
    if (who.kind !== 'user' || !rights.serviceAdministrator(who.username)) {
      reportForbidden(res, 'STS-REPORT-0045', 'forbidden',
        'That access token was issued by the default realm. It reaches ' +
        'another realm\'s reports only for a service administrator: a ' +
        'person holding Admin Read, Admin Write or Security Administrator ' +
        'on the default realm\'s ' +
        'console roster. Sign in to this realm\'s reports instead.');
      log.debug("Leaving reportAuthenticate(). Not a service " +
                "administrator.");
      return null;
    }
    who.realm = realms.DEFAULT_ID;
  } else {
    who = reportAuthenticateToken(req, res, presentation, asked);
    if (!who) {
      log.debug("Leaving reportAuthenticate(). Refused.");
      return null;
    }
  }
  const carried = String(who.scope || '').split(/\s+/).filter(
    function (part: string): boolean {
      return part.length > 0;
    });
  // AND THE POLICY, FOR THE API ITSELF: holding a report role, as the
  // access-control document's first rule reads it. Every definition and
  // job is asked about again, one row at a time, where it is reached.
  const policy = rights.mayReach(who, req.method);
  if (!policy.allowed) {
    log.info('report-api: the access policy refused ' + req.method + ' ' +
             (req.originalUrl || req.url) + ' for ' + who.username + '. ' +
             policy.why);
    reportForbidden(res, 'STS-REPORT-0044', 'forbidden',
      'The access policy refused this request. ' + policy.why +
      ' This token carries ' + (carried.join(', ') || '(none)') +
      ', which is the role(s) ' + (who.roles.length ? who.roles.join(', ')
                                                     : '(none)') +
      '. The report API needs REPORT_USE or REPORT_ADMIN; the document is ' +
      'on /admin/xacml and xacml.enforceAccess turns the layer off.');
    log.debug("Leaving reportAuthenticate(). The policy refused.");
    return null;
  }
  log.debug("Leaving reportAuthenticate().");
  return who;
}

// The token's own checks, in the realm they are asked in: the ambient one,
// or the default realm's for a service administrator's token (above).
// `asked` is the realm the request is about, whose audit log records a
// refusal, as `/admin-api`'s does.
function reportAuthenticateToken(req: any, res: any, presentation: any,
    asked: string): any {
  log.debug("Entering reportAuthenticateToken().");
  const deps = reportDepsOf();
  let claims: any = null;
  let opaqueAccess = false;
  try {
    claims = deps.helpers.verifyOwnJws(presentation.token);
  } catch (err) {
    log.debug("Caught in reportAuthenticateToken(): " +
      ((err && err.message) || err));
    claims = null;
  }
  if (!claims && presentation.token.indexOf('.') < 0) {
    const found = deps.opaque.lookup(presentation.token);
    if (found.kind === 'active' ||
        (found.kind === 'inactive' && found.why === 'expired')) {
      claims = found.claims;
      opaqueAccess = true;
    } else if (found.kind === 'inactive' && found.why === 'revoked') {
      reportUnauthenticated(res, 'STS-REPORT-0012', 'invalid_token',
        'That access token has been revoked, or the account it was ' +
        'issued to is disabled.');
      log.debug("Leaving reportAuthenticateToken(). Revoked handle.");
      return null;
    } else if (found.kind === 'unknown' && deps.opaque.issuesOpaque()) {
      const limited = deps.opaque.noteMiss(req);
      if (limited) {
        res.set('Retry-After', String(limited.retryAfterS));
        reportSend(res, HttpStatus.TOO_MANY_REQUESTS, 'STS-OAUTH-0983',
                   'invalid_token',
          'Too many attempts. Wait ' + limited.retryAfterS +
          ' seconds and try again.');
        log.debug("Leaving reportAuthenticateToken(). Too many handles.");
        return null;
      }
      reportUnauthenticated(res, 'STS-OAUTH-0980', 'invalid_token',
        'That access token is not valid.');
      log.debug("Leaving reportAuthenticateToken(). Unknown handle.");
      return null;
    }
  }
  if (!claims) {
    reportUnauthenticated(res, 'STS-REPORT-0007', 'invalid_token',
      'That access token was not issued by this realm, or its ' +
      'signature does not verify.');
    log.debug("Leaving reportAuthenticateToken(). Does not verify.");
    return null;
  }
  const now = Math.floor(Date.now() / 1000);
  if (claims.exp && Number(claims.exp) <= now) {
    reportUnauthenticated(res, 'STS-REPORT-0008', 'invalid_token',
      'That access token has expired.');
    log.debug("Leaving reportAuthenticateToken(). Expired.");
    return null;
  }
  if (!opaqueAccess) {
    const typ = deps.jwt.typOf(presentation.token);
    if (!deps.jwt.isAccessTokenType(typ)) {
      reportUnauthenticated(res, 'STS-REPORT-0009', 'invalid_token',
        'That token is not an access token.');
      log.debug("Leaving reportAuthenticateToken(). Not an access token.");
      return null;
    }
  }
  const base = deps.helpers.baseUrlOf(req);
  if (!deps.jwt.isHostedIssuer(claims.iss, base)) {
    reportUnauthenticated(res, 'STS-REPORT-0010', 'invalid_token',
      'That access token was issued by another authorization server.');
    log.debug("Leaving reportAuthenticateToken(). Another issuer.");
    return null;
  }
  const audiences = Array.isArray(claims.aud) ? claims.aud :
    (claims.aud === undefined || claims.aud === null ? [] : [claims.aud]);
  if (!reportAudienceOk(audiences, base)) {
    reportForbidden(res, 'STS-REPORT-0011', 'invalid_token',
      'That access token is not for this API.');
    log.debug("Leaving reportAuthenticateToken(). Another audience.");
    return null;
  }
  if (deps.helpers.subjectIsGone(claims.sub) &&
      require('../common/mode').refusesTokenForGoneSubject()) {
    reportUnauthenticated(res, 'STS-REPORT-0059', 'invalid_token',
      'The person this access token names no longer exists.');
    log.debug("Leaving reportAuthenticateToken(). The subject is gone.");
    return null;
  }
  // `sub` first: it cannot be reassigned and a username can (ASVS 5.0.0 10.3.3).
  const person = String(deps.helpers.nameForSubject(claims.sub) ||
    claims.username || '');
  // Judged where it was issued, which is the realm these checks run in: the
  // default realm for a service administrator's token (above).
  const standing = TokenStanding.refusal(claims,
    String(require('../common/realms').currentId()), asked);
  if (standing === 'unreadable') {
    reportSend(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-REPORT-0064',
               'temporarily_unavailable',
      'Whether that access token still stands could not be read. Try again.');
    log.debug("Leaving reportAuthenticateToken(). Unreadable.");
    return null;
  }
  if (standing === 'session') {
    reportUnauthenticated(res, 'STS-REPORT-0013', 'invalid_token',
      'That access token was issued on a sign-on session that has ' +
      'ended.');
    log.debug("Leaving reportAuthenticateToken(). Session ended.");
    return null;
  }
  if (standing === 'elsewhere') {
    reportUnauthenticated(res, 'STS-REPORT-0065', 'invalid_token',
      'That access token was issued to an agent of another realm. An agent ' +
      'works in its own realm only.');
    log.debug("Leaving reportAuthenticateToken(). An agent of another realm.");
    return null;
  }
  if (TokenStanding.unverifiedRefused(claims,
      String(require('../common/realms').currentId()), asked)) {
    reportUnauthenticated(res, 'STS-REPORT-0066', 'invalid_token',
      'That access token was issued about somebody its issuer did not ' +
      'verify (sts_unverified_subject).');
    log.debug("Leaving reportAuthenticateToken(). An unverified subject.");
    return null;
  }
  if (standing === 'registration') {
    // Its own code and row, as `/admin-api` has it (#1395); the caller is
    // told what a revoked token's is.
    const realms = require('../common/realms');
    realms.run(realms.get(asked), function (): void {
      require('../common/audit').audit({
        action: 'authentication.refused', actor: String(claims.sub || ''),
        errorCode: 'STS-SREG-0014', protocol: 'Report API',
        channel: 'http', target: String(claims.sub || ''),
        summary: 'a report API token was refused: the account it was ' +
                 'issued to has a registration status that blocks ' +
                 'authentication',
        detail: { door: 'report-api' }
      });
    });
    reportUnauthenticated(res, 'STS-SREG-0014', 'invalid_token',
      'That access token has been revoked, or the account it was ' +
      'issued to is disabled.');
    log.debug("Leaving reportAuthenticateToken(). Registration.");
    return null;
  }
  if (standing) {
    reportUnauthenticated(res, 'STS-REPORT-0012', 'invalid_token',
      'That access token has been revoked, or the account it was ' +
      'issued to is disabled.');
    log.debug("Leaving reportAuthenticateToken(). " + standing + ".");
    return null;
  }
  const certificateProblem = deps.mtls.checkBinding(claims, req, true);
  if (certificateProblem) {
    reportUnauthenticated(res, 'STS-REPORT-0014', 'invalid_token',
      certificateProblem.description);
    log.debug("Leaving reportAuthenticateToken(). Certificate binding.");
    return null;
  }
  const boundJkt = deps.dpop.jktOf(claims);
  let proofOk = false;
  if (boundJkt) {
    if (presentation.scheme !== 'dpop') {
      reportUnauthenticated(res, 'STS-REPORT-0015', 'invalid_token',
        'That access token is DPoP-bound, so it must be sent as DPoP.');
      log.debug("Leaving reportAuthenticateToken(). Sent as Bearer.");
      return null;
    }
    const checked = deps.dpop.verifyProof(req.headers.dpop, {
      htm: req.method,
      htu: deps.dpop.htuOf(req),
      accessToken: presentation.token,
      expectedJkt: boundJkt,
      req: req
    });
    if (!checked.ok) {
      if (checked.needNonce) {
        res.set('DPoP-Nonce', deps.dpop.issueNonce());
        res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
        reportSend(res, reportHttpStatus('STS-REPORT-0015'),
          checked.errorCode || 'STS-REPORT-0015', 'use_dpop_nonce',
          checked.description);
        log.debug("Leaving reportAuthenticateToken(). Nonce wanted.");
        return null;
      }
      reportUnauthenticated(res,
        checked.errorCode || 'STS-REPORT-0015', 'invalid_dpop_proof',
        checked.description);
      log.debug("Leaving reportAuthenticateToken(). Proof refused.");
      return null;
    }
    proofOk = true;
  }
  const issuedTo = String(claims.client_id || '');
  let entry: any = {};
  try {
    entry = deps.applications.clientConfigOf(issuedTo) || {};
  } catch (err) {
    log.debug("Caught in reportAuthenticateToken(): " +
      ((err && err.message) || err));
    entry = {};
  }
  const clientBound = deps.sender.dpopBoundPublicClient(issuedTo,
    entry.token_endpoint_auth_method);
  const thumb = deps.mtls.boundThumbprintOf(claims);
  const required = deps.sender.accessTokenRefusal({
    where: 'the report API',
    clientBound: clientBound,
    boundJkt: boundJkt,
    proofOk: proofOk,
    boundThumbprint: thumb,
    certificate: !!deps.mtls.peerCertificate(req),
    certificateMatches: !!thumb && deps.mtls.peerVerified(req) &&
      deps.mtls.presentedThumbprint(req) === thumb,
    mtlsAvailable: deps.mtls.available()
  });
  if (required) {
    reportUnauthenticated(res, required.errorCode, required.error,
      required.description);
    log.debug("Leaving reportAuthenticateToken(). Sender constraint.");
    return null;
  }
  // A CLIENT'S OWN TOKEN IS A CALLER SINCE #1030: an application holding
  // REPORT_USE or REPORT_ADMIN as a member is issued the scope on
  // client_credentials and reaches only what it defined, as the policy
  // decides. (STS-REPORT-0016 refused it until then.)
  if (!claims.sub) {
    reportForbidden(res, 'STS-REPORT-0017', 'forbidden',
      'That access token names no subject.');
    log.debug("Leaving reportAuthenticateToken(). No subject.");
    return null;
  }
  // `report:read` READS AND NOTHING ELSE (#2168, ASVS 5.0.0 10.2.3): the
  // reports application signs in with it and asks a second authorization
  // for `report:use report:admin` the first time it writes. On any other
  // method it is not counted at all, so a token carrying it beside
  // `report:use` never writes as a report administrator through it; a
  // `report:use` or `report:admin` token is answered as it always was.
  // Status is a read (#2447): a POST of the status handle changes
  // nothing, and `report:read` is enough. Every other POST stays a write.
  const reading = reportMethod(req) === 'GET' ||
    (reportMethod(req) === 'POST' &&
     /\/transactions\/status\/?$/.test(String(req.path || '')));
  // An undeclared `report:read` is set aside as `declaredAdminScopes()`
  // sets one aside at the management API: the call goes on with what
  // else the token carries, and is refused only if that is nothing.
  const presented = String(claims.scope || '').split(/\s+/).filter(
    function (part: string): boolean {
      return part.length > 0 && (reading || part !== READ_SCOPE);
    });
  const readUndeclared = presented.indexOf(READ_SCOPE) >= 0 &&
    !deps.scopes.declares(issuedTo, READ_SCOPE);
  const carried = presented.filter(function (part: string): boolean {
    return !readUndeclared || part !== READ_SCOPE;
  });
  const wantsUse = carried.indexOf('report:use') >= 0;
  const wantsAdmin = carried.indexOf('report:admin') >= 0;
  const wantsRead = carried.indexOf(READ_SCOPE) >= 0;
  if (readUndeclared && !wantsUse && !wantsAdmin) {
    reportForbidden(res, 'STS-REPORT-0017', 'forbidden',
      'The client this token was issued to no longer holds a delegated ' +
      'permission grant of report:read (urn:sts:report-api:report:read on ' +
      'sts-report-api, #2168).');
    log.debug("Leaving reportAuthenticateToken(). report:read undeclared.");
    return null;
  }
  if (!wantsUse && !wantsAdmin && !wantsRead) {
    res.set('WWW-Authenticate',
      'DPoP error="insufficient_scope", scope="' + SCOPE_CHALLENGE + '"');
    reportForbidden(res, 'STS-REPORT-0017', 'insufficient_scope',
      'That access token does not carry report:use or report:admin' +
      (reading ? ', or report:read for a read' : '') + '.');
    log.debug("Leaving reportAuthenticateToken(). No report scope.");
    return null;
  }
  if ((wantsUse && !deps.scopes.declares(issuedTo, 'report:use')) ||
      (wantsAdmin && !deps.scopes.declares(issuedTo, 'report:admin'))) {
    reportForbidden(res, 'STS-REPORT-0017', 'forbidden',
      'The client this token was issued to no longer holds a delegated ' +
      'permission grant of ' +
      'that report scope (urn:sts:report-api:report:use or ' +
      'urn:sts:report-api:report:admin on sts-report-api, #1141).');
    log.debug("Leaving reportAuthenticateToken(). Undeclared.");
    return null;
  }
  // HELD ∩ CARRIED (#1030), the management API's reading: the roles the
  // subject holds NOW in this realm, less any whose permission the token
  // does not carry. A role taken away after the token was minted refuses
  // the call at once.
  const caller = rights.callerOf(claims, carried);
  if (!caller.ok) {
    reportForbidden(res, caller.code, caller.error || 'forbidden',
      caller.description);
    log.debug("Leaving reportAuthenticateToken(). A role was withdrawn.");
    return null;
  }
  // The audit row names who the token says this is (#1537).
  // The realm is the one these checks run in, which issued the token.
  res.locals.apiCaller = { name: person,
    realm: String(require('../common/realms').currentId()) };
  // The token's `jti`, for the transaction registry's session binding
  // (#2447). It is not a member of the caller `/me` answers.
  res.locals.reportTokenJti = String(claims.jti || '');
  log.debug("Leaving reportAuthenticateToken().");
  return caller.who;
}

function reportParts(req: any): string[] {
  log.debug("Entering reportParts().");
  const path = String(req.path || '');
  const at = path.indexOf(BASE);
  const rest = at >= 0 ? path.slice(at + BASE.length) : path;
  const parts = rest.split('/').filter(function (part: string): boolean {
    return part.length > 0;
  });
  log.debug("Leaving reportParts().");
  return parts;
}

function reportMethod(req: any): string {
  log.debug("Entering reportMethod().");
  const method = req.method === 'HEAD' ? 'GET' : String(req.method || '');
  log.debug("Leaving reportMethod().");
  return method;
}

function reportPageLimit(req: any): number {
  log.debug("Entering reportPageLimit().");
  let limit = 50;
  const raw = req.query ? req.query.limit : undefined;
  if (raw !== undefined && raw !== '') {
    const parsed = Number(raw);
    if (parsed >= 1 && parsed <= 200) {
      limit = parsed;
    } else if (parsed > 200) {
      limit = 200;
    }
  }
  log.debug("Leaving reportPageLimit().");
  return limit;
}

function reportMissingDefinition(res: any): void {
  log.debug("Entering reportMissingDefinition().");
  reportSend(res, reportHttpStatus('STS-REPORT-0019'), 'STS-REPORT-0019',
    'not_found', 'No such definition.');
  log.debug("Leaving reportMissingDefinition().");
}

function reportMissingJob(res: any, who: any, job: any): void {
  log.debug("Entering reportMissingJob().");
  reportRetrieveRefused(who, job, 'STS-REPORT-0020');
  reportSend(res, reportHttpStatus('STS-REPORT-0020'), 'STS-REPORT-0020',
    'job_not_found', 'No such job.');
  log.debug("Leaving reportMissingJob().");
}

function reportJobVisible(who: any, job: any): boolean {
  log.debug("Entering reportJobVisible().");
  if (!job) {
    log.debug("Leaving reportJobVisible(). None.");
    return false;
  }
  // THE POLICY DECIDES (#1030): the job's owner through the first rule, a
  // report administrator or a shared group's member — through the
  // definition the job ran — through the third.
  const definition = job.definitionId ?
    stores.getDefinition(job.definitionId) : null;
  const visible = rights.canSeeJob(who, job, definition);
  log.debug("Leaving reportJobVisible().");
  return visible;
}

// THE OWNER'S NAME (#986): a definition's `owner` is a subject
// (`urn:uuid:<entryUUID>`), which no reader can place. The page shows the
// person's display name, or their username, and keeps the subject beside
// it. The subject resolver (`helpers.nameForSubject()`, filled by the
// directory) gives the username; the entry gives `displayName` or `cn`.
// A subject that names nobody here — a deleted person, another realm's —
// is shown as it is. The directory is reached lazily: by request time it
// is loaded, and a load-time require of a JavaScript route module would
// move its routes (root CLAUDE.md, rule 1).
function reportOwnerName(owner: string, ownerRealm?: string): string {
  log.debug("Entering reportOwnerName().");
  // An owner from another realm (#1038) is named in THEIR realm.
  if (ownerRealm) {
    const named = rights.inOwnerRealm(ownerRealm, function (): string {
      return reportOwnerName(owner);
    });
    log.debug("Leaving reportOwnerName(). In " + ownerRealm + '.');
    return named;
  }
  const helpers = require('../common/helpers');
  const username = String(helpers.nameForSubject(owner) || '');
  if (!username) {
    log.debug("Leaving reportOwnerName(). Nobody.");
    return '';
  }
  let shown = username;
  const ldap = require('../ldap/ldap_server');
  const entry = typeof ldap.existingUserEntry === 'function' ?
    ldap.existingUserEntry(username) : null;
  // The name a person is shown by is the User's (#1579).
  const user = Classes.User.fromEntry((entry && entry.attributes) || {});
  shown = user.displayName || (user.cn || [])[0] || username;
  log.debug("Leaving reportOwnerName().");
  return shown;
}

function reportDefinitionView(who: any, row: any): any {
  log.debug("Entering reportDefinitionView().");
  const editable = !!row && rights.canEdit(who, row);
  const view: any = {
    id: row.id,
    name: row.name,
    owner: row.owner,
    ownerName: reportOwnerName(String(row.owner || ''),
      String(row.ownerRealm || '')),
    schedule: row.schedule || '',
    scheduleEnabled: !!row.scheduleEnabled,
    // When the schedule next runs and which occurrence it last took, so
    // the page can tell "not due yet" from "skipped" (#989's follow-up).
    nextRunAt: jobs.scheduleTimes(row).nextRunAt,
    lastSlotAt: jobs.scheduleTimes(row).lastSlotAt,
    notify: !!row.notify,
    editable: editable,
    createdAt: jobs.iso(row.createdAt),
    modifiedAt: jobs.iso(row.modifiedAt)
  };
  if (editable) {
    if (reportStoredHolds(row)) {
      view.document = stores.copy(row.document);
      view.parameters = row.parameters ? stores.copy(row.parameters) : null;
    }
    view.groups = (row.groups || []).slice();
    view.failures = (row.failures || []).slice();
  }
  log.debug("Leaving reportDefinitionView().");
  return view;
}

// A DEFINITION STORED BEFORE THE MODEL GREW A BOUND (#1579): a filter's
// `param` was any length until rcbj's decision of 2026-11-11 made it 1 to 64
// characters, and there is no migration (no backward compatibility). Every
// answer is held to the model (`common/response_models.ts`), so such a row's
// document in a view would turn the whole list into a 500. It is answered
// without its document and parameters instead: the owner still sees it, can
// replace its document or delete it, and a run of it is refused 400 for its
// query (`tests/report_parameter_names.js`, D). Noted once per row.
const reportStaleNoted = new Set<string>();

function reportStoredHolds(row: any): boolean {
  log.debug("Entering reportStoredHolds().");
  const holds = reportWriteIssues('QueryDocument', row.document).length ===
    0 && (row.parameters == null ||
    reportWriteIssues('ParameterBag', row.parameters).length === 0);
  if (!holds && !reportStaleNoted.has(String(row.id))) {
    reportStaleNoted.add(String(row.id));
    log.warn(errorCodes.tag('STS-REPORT-0060') + 'report: a stored ' +
      'definition no longer holds to the model, and is answered without ' +
      'its document.');
  }
  log.debug("Leaving reportStoredHolds().");
  return holds;
}

// Every operation the index advertises, with the transaction it redeems
// (#2447). A require that fails leaves every mark null.
function reportIndexOperations(): any[] {
  log.debug("Entering reportIndexOperations().");
  let tx: any = null;
  try {
    tx = require('../common/transactions');
  } catch (err) {
    log.debug("Caught in reportIndexOperations(): " +
      ((err && err.message) || err));
  }
  const paths: any = OpenApi.document(new Catalog()).paths || {};
  const verbs = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options'];
  const out: any[] = [];
  Object.keys(paths).forEach(function (template: string): void {
    const item = paths[template] || {};
    verbs.forEach(function (verb: string): void {
      const op = item[verb];
      if (!op || !op.operationId) {
        return;
      }
      let transaction: any = null;
      if (tx) {
        const decl = tx.declaration('report', String(op.operationId));
        const kind = decl && decl.type;
        if (kind === 'api' || kind === 'navigation') {
          transaction = { type: kind };
        }
      }
      out.push({
        method: verb.toUpperCase(),
        path: template,
        operationId: String(op.operationId),
        transaction: transaction
      });
    });
  });
  log.debug("Leaving reportIndexOperations(). " + out.length);
  return out;
}

function reportServeIndex(res: ReportAnswering<'getIndex'>): void {
  log.debug("Entering reportServeIndex().");
  // Empty where the build may not be shown (#2142): a reader of reports is
  // not necessarily an administrator.
  const shown = require('../common/mode').publishesBuildDetail();
  reportJson(res, HttpStatus.OK, {
    service: 'report',
    catalog: BASE + '/catalog',
    realms: BASE + '/realms',
    version: {
      version: shown ? APP_VERSION.version : '',
      stamped: APP_VERSION.stamped === true,
      buildInfo: shown ? APP_BUILD_INFO : ''
    },
    // Which operations redeem an identifier (#2447). Null on every
    // operation this slice does not protect. The helper no-ops until it
    // has read this list.
    operations: reportIndexOperations()
  });
  log.debug("Leaving reportServeIndex().");
}

// THE REALMS, FOR THE APPLICATION'S SWITCH (#986): the realm this token's
// request is in, and — where realms are active — every realm with its id,
// name and prefix, the rows the console's shell view carries for its own
// switcher (`admin-ui/admin.ts`, `shellJson()`). The names are what the
// realm chooser already shows an anonymous visitor, so a report token is
// not told anything the sign-in page does not say. With realms off the
// list is null and the application names the realm it is in.
function reportRealmsView(): any {
  log.debug("Entering reportRealmsView().");
  const realms = require('../common/realms');
  const current = realms.current() || {};
  const view = {
    current: {
      id: String(realms.currentId() || ''),
      name: String(current.name || ''),
      prefix: String(realms.currentPrefix() || '')
    },
    realms: realms.active()
      ? realms.list().map(function (one: any): any {
        return { id: one.id, name: one.name, prefix: realms.prefixOf(one) };
      })
      : null
  };
  log.debug("Leaving reportRealmsView().");
  return view;
}

// THE SCHEDULES (#992): every definition that carries a schedule, with what
// the definition page shows of it and its recent scheduled jobs. A
// report:use token sees the definitions it owns or is shared, as
// /definitions does; report:admin sees every one in the realm and may name
// one owner (`?owner=`, a subject or a username). A non-administrator who
// names an owner is refused rather than narrowed to their own, so the
// answer never quietly means something other than what was asked.
import ReportProperties = require('./properties');
const SCHEDULES_PER = ReportProperties.SCHEDULES_PER;
const SCHEDULES_PER_MAX = ReportProperties.SCHEDULES_PER_MAX;
const SCHEDULE_JOBS_SHOWN = ReportProperties.SCHEDULE_JOBS_SHOWN;

function reportOwnerAsked(asked: string): string {
  log.debug("Entering reportOwnerAsked().");
  const text = String(asked || '').trim();
  if (!text) {
    log.debug("Leaving reportOwnerAsked(). None.");
    return '';
  }
  if (/^urn:uuid:/i.test(text)) {
    log.debug("Leaving reportOwnerAsked(). A subject.");
    return text;
  }
  const helpers = require('../common/helpers');
  const subject = String(helpers.subjectForName(text) || '');
  log.debug("Leaving reportOwnerAsked(). " + (subject ? 'Resolved.' :
    'Unknown name.'));
  return subject || text;
}

function reportSchedulesView(who: any, query: any): any {
  log.debug("Entering reportSchedulesView().");
  const q = query || {};
  const admin = rights.isAdmin(who);
  const ownerAsked = reportOwnerAsked(q.owner);
  if (ownerAsked && !admin && ownerAsked !== who.subject) {
    log.debug("Leaving reportSchedulesView(). Another owner, refused.");
    return { ok: false, code: 'STS-REPORT-0038', error: 'forbidden',
      description: 'Only a realm administrator may list another ' +
        'account\'s schedules.' };
  }
  const rows = stores.listDefinitions().filter(function (row: any): boolean {
    if (!row.schedule) {
      return false;
    }
    if (ownerAsked && row.owner !== ownerAsked) {
      return false;
    }
    return rights.canSee(who, row);
  });
  rows.sort(function (left: any, right: any): number {
    return String(left.name).localeCompare(String(right.name));
  });
  const per = Math.min(SCHEDULES_PER_MAX, Math.max(1,
    Math.floor(Number(q.per) || SCHEDULES_PER)));
  const pages = Math.max(1, Math.ceil(rows.length / per));
  const page = Math.min(pages, Math.max(1, Math.floor(Number(q.page) || 1)));
  const allJobs = stores.listJobs();
  const schedules = rows.slice((page - 1) * per, page * per).map(
    function (row: any): any {
      const times = jobs.scheduleTimes(row);
      const own = allJobs.filter(function (job: any): boolean {
        return job.definitionId === row.id &&
          job.queuedBecause === 'schedule';
      });
      own.sort(function (a: any, b: any): number {
        return Number(b.submittedAt || 0) - Number(a.submittedAt || 0);
      });
      const notes = (Array.isArray(row.failures) ? row.failures : [])
        .slice(-3).reverse().map(function (note: any): any {
          return { at: jobs.iso(note && note.at),
                   description: String((note && note.description) || '') };
        });
      return {
        definition: {
          id: row.id,
          name: row.name,
          owner: row.owner,
          ownerName: reportOwnerName(String(row.owner || ''),
      String(row.ownerRealm || '')),
          schedule: row.schedule,
          scheduleEnabled: !!row.scheduleEnabled,
          notify: !!row.notify,
          nextRunAt: times.nextRunAt,
          lastSlotAt: times.lastSlotAt,
          failures: notes
        },
        jobs: own.slice(0, SCHEDULE_JOBS_SHOWN).map(function (job: any): any {
          return jobs.jobView(job, false);
        }),
        jobCount: own.length
      };
    });
  log.debug("Leaving reportSchedulesView(). " + rows.length + '.');
  return {
    ok: true,
    scope: admin ? 'realm' : 'mine',
    owner: ownerAsked || null,
    page: page,
    pages: pages,
    per: per,
    total: rows.length,
    schedules: schedules
  };
}

function reportServeSchedules(
    req: ReportRequest<'getSchedules'>,
    res: ReportAnswering<'getSchedules'>,
    who: any): void {
  log.debug("Entering reportServeSchedules().");
  const view = reportSchedulesView(who, (req && req.query) || {});
  if (!view.ok) {
    reportSend(res, reportHttpStatus(view.code), view.code, view.error,
      view.description);
    log.debug("Leaving reportServeSchedules(). Refused.");
    return;
  }
  delete view.ok;
  reportJson(res, HttpStatus.OK, view);
  log.debug("Leaving reportServeSchedules().");
}

// THE GROUP SEARCH (#989): the definition page's pane, five a page, over
// the realm's resident groups, each with its own address so the page can
// say which groups a notice could reach.
function reportServeGroups(
    req: ReportRequest<'getGroups'>,
    res: ReportAnswering<'getGroups'>): void {
  log.debug("Entering reportServeGroups().");
  const query = (req && req.query) || {};
  reportJson(res, HttpStatus.OK, sources.groupSearch(String(query.q || ''),
    Number(query.page || 1)));
  log.debug("Leaving reportServeGroups().");
}

// AN ANNOUNCEMENT (#1086), collected by every open report tab: what an
// administrator broadcast to this application, as its receiver kept it.
// Everybody signed in to it sees the same announcements — they are about
// nobody — so there is no narrowing by person here.
// WHAT THE USER MENU DRAWS (#719): the reader's own photo. This application
// signs in with no directory view of its own, so this is the one thing it asks
// about the person, and it answers only about the token's.
function reportServeMe(
    res: ReportAnswering<'getMe'>,
    who: any): void {
  log.debug("Entering reportServeMe().");
  reportJson(res, HttpStatus.OK, { photo: who && who.kind === 'user'
    ? require('../common/profile_photo').pathFor(String(who.username || ''))
    : '' });
  log.debug("Leaving reportServeMe().");
}

function reportServeAnnouncements(
    req: ReportRequest<'getAnnouncements'>,
    res: ReportAnswering<'getAnnouncements'>): void {
  log.debug("Entering reportServeAnnouncements().");
  const since = Number(((req && req.query) || {}).since || 0) || 0;
  reportJson(res, HttpStatus.OK, require('../ssf/ssf_receivers')
    .announcementsFor('report', since));
  log.debug("Leaving reportServeAnnouncements().");
}

// THIS APPLICATION'S SHARED SIGNALS INBOX (#1042): what its own stream
// delivered in the realm, as `ssf/ssf_receivers.ts` recorded it. A report
// ADMINISTRATOR sees every signal, as an administrator does on the console;
// anybody else sees the signals about themselves (the receiver's `own`, the
// portal's fail-closed rule), and an application, which is nobody, sees none.
// The person is their username, their subject and their address, which the
// directory is asked for — what the portal reads off its session.
const SIGNALS_PER_PAGE = ReportProperties.SIGNALS_PER_PAGE;

async function reportServeSignals(
    req: ReportRequest<'getSignals'>,
    res: ReportAnswering<'getSignals'>,
    who: any): Promise<void> {
  log.debug("Entering reportServeSignals().");
  const signals = require('../ssf/ssf_receivers');
  const everyone = rights.isAdmin(who);
  let person: any = null;
  if (!everyone) {
    person = who && who.kind === 'user'
      ? { username: String(who.username || ''),
          sub: String(who.subject || ''),
          mail: await sources.personMail(String(who.username || '')) }
      : { username: '', sub: '', mail: '' };
  }
  const view = signals.view(signals.REPORT, { person: person });
  const rows: any[] = view.received || [];
  const query = (req && req.query) || {};
  const wantedPer = Math.floor(Number(query.per || SIGNALS_PER_PAGE));
  const per = Number.isFinite(wantedPer) && wantedPer >= 1
    ? Math.min(wantedPer, 100) : SIGNALS_PER_PAGE;
  const pages = Math.max(1, Math.ceil(rows.length / per));
  const asked = Math.floor(Number(query.page || 1));
  const page = Math.min(Math.max(1, Number.isFinite(asked) ? asked : 1),
    pages);
  const status: any = view.status || {};
  reportJson(res, HttpStatus.OK, {
    scope: everyone ? 'realm' : 'own',
    receiving: !(status.why && status.why.length),
    why: Array.isArray(status.why) ? status.why : [],
    total: rows.length,
    page: page,
    pages: pages,
    per: per,
    rows: rows.slice((page - 1) * per, page * per)
      .map(function (row: any): any {
        return { at: row.at, name: row.name, vocabulary: row.vocabulary,
                 type: (row.types || [])[0] || '', subject: row.subject,
                 verified: !!row.verified,
                 reactions: (row.reactions || []).map(function (r: any):
                     any {
                   return { failed: !!r.failed, skipped: r.skipped || '',
                            observed: !!r.observed,
                            ended: Number(r.ended || 0),
                            revoked: Number(r.revoked || 0) };
                 }) };
      })
  });
  log.debug("Leaving reportServeSignals(). " + rows.length + " held.");
}

function reportServeRealms(
    res: ReportAnswering<'getRealms'>): void {
  log.debug("Entering reportServeRealms().");
  reportJson(res, HttpStatus.OK, reportRealmsView());
  log.debug("Leaving reportServeRealms().");
}

function reportServeOpenApi(
    res: ReportAnswering<'getOpenApi'>): void {
  log.debug("Entering reportServeOpenApi().");
  // The catalog is the field reference. This document names the routes
  // and points at it, so a new field is not written twice.
  reportJson(res, HttpStatus.OK, OpenApi.document(new Catalog()));
  log.debug("Leaving reportServeOpenApi().");
}

function reportServeCatalog(
    res: ReportAnswering<'getCatalog'>,
    who: any): void {
  log.debug("Entering reportServeCatalog().");
  const catalog = new Catalog();
  reportJson(res, HttpStatus.OK, {
    sources: catalog.list().map(function (src: any): any {
      return reportPublicSource(src, who);
    })
  });
  log.debug("Leaving reportServeCatalog().");
}

function reportServeSource(
    res: ReportAnswering<'getCatalogSource'>,
    who: any,
    id: string): void {
  log.debug("Entering reportServeSource().");
  const catalog = new Catalog();
  const src = catalog.source(id);
  if (!src) {
    reportSend(res, reportHttpStatus('STS-REPORT-0001'),
      'STS-REPORT-0001', 'unknown_source', 'No such source.');
    log.debug("Leaving reportServeSource(). None.");
    return;
  }
  reportJson(res, HttpStatus.OK, { source: reportPublicSource(src, who) });
  log.debug("Leaving reportServeSource().");
}

async function reportAcceptQuery(
    req: ReportRequest<'runQuery' | 'queueJob' | 'runDefinition'>,
    res: ReportAnswering<'runQuery' | 'queueJob' | 'runDefinition'>,
    who: any,
    forceAsync: boolean,
    definition: any,
    because?: string): Promise<void> {
  log.debug("Entering reportAcceptQuery().");
  const posted = reportPosted(req);
  if (posted === false) {
    reportQueryRefused(who, null, 'STS-REPORT-0004');
    reportSend(res, reportHttpStatus('STS-REPORT-0004'),
      'STS-REPORT-0004', 'invalid_query',
      'The query body is not a JSON object.');
    log.debug("Leaving reportAcceptQuery(). Bad JSON.");
    return;
  }
  // An ad hoc body IS the query document (`QueryDocument`, #1579): there is
  // no wrapper, and so no parameter outside a saved definition's run.
  let wrapped: any = null;
  if (definition) {
    wrapped = {
      document: stores.copy(definition.document),
      parameters: reportMergedParameters(definition.parameters, posted)
    };
  } else if (posted) {
    wrapped = { document: posted, parameters: null };
  }
  if (!wrapped) {
    reportQueryRefused(who, null, 'STS-REPORT-0004');
    reportSend(res, reportHttpStatus('STS-REPORT-0004'),
      'STS-REPORT-0004', 'invalid_query',
      'The query body does not name a source.');
    log.debug("Leaving reportAcceptQuery(). Unshaped.");
    return;
  }
  const document = stores.copy(wrapped.document);
  if (forceAsync) {
    document.mode = 'async';
  }
  const validated = reportValidator().validate(document,
    wrapped.parameters);
  if (!validated.ok) {
    reportApplyRefusal(res, who, validated, null, 'query');
    log.debug("Leaving reportAcceptQuery(). Refused.");
    return;
  }
  const plan = validated.plan;
  // THE SOURCE (#2126, ASVS 5.0.0 8.2.3): an administrators' source is
  // REPORT_ADMIN's to query, preview, queue or run — a saved
  // definition's question is the row's (its owner, its shares), an ad
  // hoc one the caller's own.
  const sourceRefused = rights.sourceRefusal(who, 'run', definition ? {
    kind: 'definition', owner: definition.owner,
    groups: definition.groups } : null, String(plan.source || ''));
  if (sourceRefused) {
    reportApplyRefusal(res, who, sourceRefused, plan, 'query');
    log.debug("Leaving reportAcceptQuery(). The source is refused.");
    return;
  }
  if (plan.execution === 'sync' && !forceAsync) {
    const limits = new Limits();
    const control = {
      startedMs: Date.now(),
      budgetMs: limits.syncMaxMs(),
      execution: 'sync',
      // Who the report runs as, as a job's has it (`sources.ts`).
      owner: who.username,
      ownerRealm: String(who.realm || ''),
      ownerKind: who.kind,
      cancelled: function (): boolean {
        return false;
      },
      stillOwner: function (): boolean {
        return true;
      }
    };
    const read = await sources.reportGateOne('read', plan, control);
    if (read && !read.ok && read.unbounded && plan.mode === 'auto' &&
        !forceAsync) {
      // THE READER REFUSED TO SCAN A WINDOWED DIRECTORY SYNCHRONOUSLY
      // (#985), and `auto` means "a job when it cannot be answered now":
      // the same document is accepted again as a job, under the job's
      // caps. Nothing is recorded as refused. `mode: sync` keeps the
      // refusal, which names the fields the store can filter on.
      log.info(errorCodes.tag(read.code) + 'report: an auto-mode query ' +
        'would read every person synchronously; queued as a job instead.');
      await reportAcceptQuery(req, res, who, true, definition,
        'every-person');
      log.debug("Leaving reportAcceptQuery(). Auto became a job.");
      return;
    }
    if (!read || !read.ok) {
      if (read && read.code) {
        reportApplyRefusal(res, who, read, plan, 'query');
      } else {
        const lostStatus = 409;
        reportQueryRefused(who, plan, 'STS-REPORT-0024');
        reportSend(res, lostStatus, 'STS-REPORT-0024', 'unavailable',
          'The report could not be read.');
      }
      log.debug("Leaving reportAcceptQuery(). Not read.");
      return;
    }
    const realms = require('../common/realms');
    const finished = executor.finish(plan, read.rows, limits, {
      realm: String(realms.currentId() || ''),
      when: new Date().toISOString()
    });
    if (!finished.ok) {
      reportApplyRefusal(res, who, finished, plan, 'query');
      log.debug("Leaving reportAcceptQuery(). Not rendered.");
      return;
    }
    reportQueryOk(who, plan, null);
    reportBytes(res, finished.media, finished.body, '');
    log.debug("Leaving reportAcceptQuery(). Sync.");
    return;
  }
  // Why this is a job, for the job page (#986): what the caller said, or
  // read off the plan — the mode asked for a job, the source cannot be
  // read now, or the limit is above the synchronous cap.
  let why = because || '';
  if (!why) {
    const src = reportValidator().catalog.source(plan.source);
    if (plan.mode === 'async') {
      why = 'asked';
    } else if (src && src.bounded === false) {
      why = 'source';
    } else {
      why = 'limit';
    }
  }
  const submitted = jobs.submit({
    owner: who.subject,
    ownerKind: who.kind,
    ownerRealm: who.realm || '',
    document: document,
    parameters: wrapped.parameters,
    definitionId: definition ? definition.id : null,
    definitionName: definition ? definition.name : null,
    notify: false,
    because: why,
    plan: plan
  });
  if (!submitted.ok) {
    reportApplyRefusal(res, who, submitted, plan, 'query');
    log.debug("Leaving reportAcceptQuery(). Not queued.");
    return;
  }
  reportQueryOk(who, plan, submitted.job.id);
  const accepted = 202;
  reportJson(res, accepted, { job: jobs.jobView(submitted.job, false) });
  log.debug("Leaving reportAcceptQuery(). Queued.");
}

// NUMBERED PAGES ON THE TWO LISTS (#997), the console's pattern: `page` and
// `per` (at most 200, 50 unless asked) in the query, and `page`, `pages`,
// `per` and `total` beside the rows, so the application draws the pager
// the console draws. The jobs list keeps its cursor (`after`, `limit`) for
// a caller that pages that way.
const LIST_PER = ReportProperties.LIST_PER;
const LIST_PER_MAX = ReportProperties.LIST_PER_MAX;

function reportPaging(query: any, rowCount: number): any {
  log.debug("Entering reportPaging().");
  const q = query || {};
  const asked = Number(q.per !== undefined && q.per !== '' ? q.per :
    q.limit);
  const per = Math.min(LIST_PER_MAX, Math.max(1,
    Math.floor(asked > 0 ? asked : LIST_PER)));
  const pages = Math.max(1, Math.ceil(rowCount / per));
  const page = Math.min(pages, Math.max(1, Math.floor(Number(q.page) || 1)));
  log.debug("Leaving reportPaging().");
  return { page: page, pages: pages, per: per, total: rowCount,
           from: (page - 1) * per, to: page * per };
}

function reportDefinitionsView(who: any, query: any): any {
  log.debug("Entering reportDefinitionsView().");
  const rows = stores.listDefinitions().filter(function (row: any):
      boolean {
    return rights.canSee(who, row);
  });
  rows.sort(function (left: any, right: any): number {
    return String(left.name).localeCompare(String(right.name));
  });
  const pg = reportPaging(query, rows.length);
  const view = {
    definitions: rows.slice(pg.from, pg.to).map(function (row: any): any {
      return reportDefinitionView(who, row);
    }),
    page: pg.page,
    pages: pg.pages,
    per: pg.per,
    total: pg.total
  };
  log.debug("Leaving reportDefinitionsView().");
  return view;
}

function reportServeDefinitions(
    req: ReportRequest<'getDefinitions'>,
    res: ReportAnswering<'getDefinitions'>,
    who: any): void {
  log.debug("Entering reportServeDefinitions().");
  reportJson(res, HttpStatus.OK, reportDefinitionsView(who, (req && req
    .query) || {}));
  log.debug("Leaving reportServeDefinitions().");
}

function reportCreateDefinition(
    req: ReportRequest<'createDefinition' | 'replaceDefinition'>,
    res: ReportAnswering<'createDefinition' | 'replaceDefinition'>,
    who: any,
    id: string): void {
  log.debug("Entering reportCreateDefinition().");
  const posted = reportPosted(req);
  if (posted === false || !posted) {
    reportSend(res, reportHttpStatus('STS-REPORT-0030'),
      'STS-REPORT-0030', 'invalid_query',
      'A definition is a JSON object.');
    log.debug("Leaving reportCreateDefinition(). Bad body.");
    return;
  }
  const problem = reportDefinitionProblem(posted);
  if (problem) {
    reportSend(res, reportHttpStatus('STS-REPORT-0030'),
      'STS-REPORT-0030', 'invalid_query', problem);
    log.debug("Leaving reportCreateDefinition(). Not a definition.");
    return;
  }
  let existing: any = null;
  if (id) {
    existing = stores.getDefinition(id);
    if (!existing || !rights.canEdit(who, existing)) {
      reportMissingDefinition(res);
      log.debug("Leaving reportCreateDefinition(). Not editable.");
      return;
    }
  }
  // THE SOURCE (#2126): saving a report over an administrators' source is
  // REPORT_ADMIN's. A definition saved before the rule may still be given
  // another source by its owner, or deleted; it may not be saved as it is.
  const sourceRefused = rights.sourceRefusal(who, 'write', existing ? {
    kind: 'definition', owner: existing.owner, groups: existing.groups } : {
    kind: 'definition', owner: who.subject, groups: [] },
    String((posted.document && posted.document.source) || ''));
  if (sourceRefused) {
    reportApplyRefusal(res, who, sourceRefused, null, '');
    log.debug("Leaving reportCreateDefinition(). The source is refused.");
    return;
  }
  const saved = jobs.save({
    id: id || null,
    name: posted.name,
    owner: who.subject,
    ownerKind: who.kind,
    ownerRealm: who.realm || '',
    document: posted.document,
    schedule: posted.schedule,
    scheduleEnabled: posted.scheduleEnabled,
    notify: posted.notify,
    parameters: posted.parameters,
    parameterNamesRefused: reportWriteIssues('DefinitionWrite', posted)
      .some(reportParameterNameIssue)
  });
  if (!saved.ok) {
    reportApplyRefusal(res, who, saved, null, '');
    log.debug("Leaving reportCreateDefinition(). Refused.");
    return;
  }
  reportJson(res, HttpStatus.OK, {
    definition: reportDefinitionView(who, saved.definition)
  });
  log.debug("Leaving reportCreateDefinition().");
}

function reportServeDefinition(
    res: ReportAnswering<'getDefinition'>,
    who: any,
    id: string): void {
  log.debug("Entering reportServeDefinition().");
  const row = reportIdOk(id) ? stores.getDefinition(id) : null;
  if (!row || !rights.canSee(who, row)) {
    reportMissingDefinition(res);
    log.debug("Leaving reportServeDefinition(). Hidden.");
    return;
  }
  reportJson(res, HttpStatus.OK, { definition: reportDefinitionView(who,
    row) });
  log.debug("Leaving reportServeDefinition().");
}

function reportDeleteDefinition(
    res: ReportAnswering<'deleteDefinition'>,
    who: any,
    id: string): void {
  log.debug("Entering reportDeleteDefinition().");
  const row = reportIdOk(id) ? stores.getDefinition(id) : null;
  if (!row || !rights.canEdit(who, row)) {
    reportMissingDefinition(res);
    log.debug("Leaving reportDeleteDefinition(). Hidden.");
    return;
  }
  const removed = jobs.remove(id, who.subject);
  if (!removed.ok) {
    reportApplyRefusal(res, who, removed, null, '');
    log.debug("Leaving reportDeleteDefinition(). Refused.");
    return;
  }
  reportJson(res, HttpStatus.OK, { deleted: id });
  log.debug("Leaving reportDeleteDefinition().");
}

function reportSharePosted(
    req: ReportRequest<'shareDefinition'>,
    res: ReportAnswering<'shareDefinition'>,
    who: any, id: string): void {
  log.debug("Entering reportSharePosted().");
  const row = reportIdOk(id) ? stores.getDefinition(id) : null;
  if (!row || !rights.canEdit(who, row)) {
    reportMissingDefinition(res);
    log.debug("Leaving reportSharePosted(). Hidden.");
    return;
  }
  const posted = reportPosted(req);
  const issues = posted ? reportWriteIssues('ShareWrite', posted) : [];
  if (posted === false || !posted || issues.some(function (one: any):
      boolean {
    return one.path.length < 2;
  })) {
    reportSend(res, reportHttpStatus('STS-REPORT-0031'),
      'STS-REPORT-0031', 'invalid_query',
      'Name the groups to share this definition with.');
    log.debug("Leaving reportSharePosted(). Bad body.");
    return;
  }
  if (issues.length) {
    reportSend(res, reportHttpStatus('STS-REPORT-0031'),
      'STS-REPORT-0031', 'invalid_query',
      'A share names a group this realm does not have.');
    log.debug("Leaving reportSharePosted(). Not a group.");
    return;
  }
  const shared = jobs.share({
    id: id,
    groups: posted.groups,
    actor: who.subject
  });
  if (!shared.ok) {
    reportApplyRefusal(res, who, shared, null, '');
    log.debug("Leaving reportSharePosted(). Refused.");
    return;
  }
  reportJson(res, HttpStatus.OK, {
    definition: reportDefinitionView(who, shared.definition)
  });
  log.debug("Leaving reportSharePosted().");
}

async function reportRunSaved(
    req: ReportRequest<'runDefinition'>,
    res: ReportAnswering<'runDefinition'>,
    who: any,
    id: string): Promise<void> {
  log.debug("Entering reportRunSaved().");
  const row = reportIdOk(id) ? stores.getDefinition(id) : null;
  // `run`, the act a share grants beside reading (#1030).
  if (!row || !rights.canRun(who, row)) {
    reportMissingDefinition(res);
    log.debug("Leaving reportRunSaved(). Hidden.");
    return;
  }
  const posted = reportPosted(req);
  if (posted === false) {
    reportSend(res, reportHttpStatus('STS-REPORT-0004'),
      'STS-REPORT-0004', 'invalid_query',
      'The query body is not a JSON object.');
    log.debug("Leaving reportRunSaved(). Bad JSON.");
    return;
  }
  if (reportWriteIssues('ParameterBag', posted).length) {
    reportSend(res, reportHttpStatus('STS-REPORT-0004'),
      'STS-REPORT-0004', 'invalid_query',
      'Parameters are names and values.');
    log.debug("Leaving reportRunSaved(). Not a parameter bag.");
    return;
  }
  await reportAcceptQuery(req, res, who, true, row, 'run');
  log.debug("Leaving reportRunSaved().");
}

function reportJobsView(who: any, query: any): any {
  log.debug("Entering reportJobsView().");
  const q = query || {};
  const rows = stores.listJobs().filter(function (job: any): boolean {
    return reportJobVisible(who, job);
  });
  rows.sort(function (left: any, right: any): number {
    return Number(right.submittedAt) - Number(left.submittedAt);
  });
  const after = typeof q.after === 'string' ? q.after : '';
  if (after) {
    // THE CURSOR, kept for a caller that pages by id (#956's shape).
    let start = 0;
    for (let i = 0; i < rows.length; i++) {
      if (rows[i].id === after) {
        start = i + 1;
      }
    }
    const limit = reportPageLimit({ query: q });
    const slice = rows.slice(start, start + limit);
    const more = start + slice.length < rows.length;
    log.debug("Leaving reportJobsView(). By cursor.");
    return {
      jobs: slice.map(function (job: any): any {
        return jobs.jobView(job, false);
      }),
      next: more && slice.length ? slice[slice.length - 1].id : null,
      total: rows.length
    };
  }
  const pg = reportPaging(q, rows.length);
  const slice = rows.slice(pg.from, pg.to);
  const view = {
    jobs: slice.map(function (job: any): any {
      return jobs.jobView(job, false);
    }),
    // `next` is kept for a caller that mixes the two: the last id of this
    // page, or null on the last page.
    next: pg.page < pg.pages && slice.length ? slice[slice.length - 1].id :
      null,
    page: pg.page,
    pages: pg.pages,
    per: pg.per,
    total: pg.total
  };
  log.debug("Leaving reportJobsView().");
  return view;
}

function reportServeJobs(
    req: ReportRequest<'getJobs'>,
    res: ReportAnswering<'getJobs'>,
    who: any): void {
  log.debug("Entering reportServeJobs().");
  reportJson(res, HttpStatus.OK, reportJobsView(who, (req && req.query) || {}));
  log.debug("Leaving reportServeJobs().");
}

function reportServeJob(
    res: ReportAnswering<'getJob'>,
    who: any,
    id: string): void {
  log.debug("Entering reportServeJob().");
  const job = reportIdOk(id) ? stores.getJob(id) : null;
  if (!reportJobVisible(who, job)) {
    reportMissingJob(res, who, job);
    log.debug("Leaving reportServeJob(). Hidden.");
    return;
  }
  // Everything about the job for whoever may stop it — its owner or a
  // report administrator — as the policy decides (#1030).
  const full = rights.canEdit(who, { kind: 'job', owner: job.owner });
  reportJson(res, HttpStatus.OK, { job: jobs.jobView(job, full) });
  log.debug("Leaving reportServeJob().");
}

function reportStopPosted(
    res: ReportAnswering<'cancelJob'>,
    who: any,
    id: string): void {
  log.debug("Entering reportStopPosted().");
  const job = reportIdOk(id) ? stores.getJob(id) : null;
  if (!reportJobVisible(who, job)) {
    reportMissingJob(res, who, job);
    log.debug("Leaving reportStopPosted(). Hidden.");
    return;
  }
  const stopped = jobs.cancel(job, who.subject);
  if (!stopped.ok) {
    reportApplyRefusal(res, who, stopped, job, 'retrieve');
    log.debug("Leaving reportStopPosted(). Refused.");
    return;
  }
  reportJson(res, HttpStatus.OK, { job: jobs.jobView(stopped.job, false) });
  log.debug("Leaving reportStopPosted().");
}

function reportExtent(format: string): string {
  log.debug("Entering reportExtent().");
  let ext = 'json';
  if (format === 'csv' || format === 'pdf') {
    ext = format;
  }
  log.debug("Leaving reportExtent().");
  return ext;
}

async function reportServeResult(
    res: ReportAnswering<'getJobResult'>,
    who: any, id: string): Promise<void> {
  log.debug("Entering reportServeResult().");
  const job = reportIdOk(id) ? stores.getJob(id) : null;
  if (!reportJobVisible(who, job)) {
    reportMissingJob(res, who, job);
    log.debug("Leaving reportServeResult(). Hidden.");
    return;
  }
  if (job.status === 'expired') {
    reportRetrieveRefused(who, job, 'STS-REPORT-0022');
    reportSend(res, reportHttpStatus('STS-REPORT-0022'),
      'STS-REPORT-0022', 'result_expired',
      'That result has expired.');
    log.debug("Leaving reportServeResult(). Expired.");
    return;
  }
  // THE SOURCE (#2126): a result read from an administrators' source is
  // REPORT_ADMIN's to download, whoever ran it — including one a report
  // user's job produced before the rule.
  const definition = job.definitionId ?
    stores.getDefinition(job.definitionId) : null;
  const sourceRefused = rights.sourceRefusal(who, 'read', {
    kind: 'job', owner: job.owner,
    groups: definition && Array.isArray(definition.groups) ?
      definition.groups : [] }, String(job.source || ''));
  if (sourceRefused) {
    reportApplyRefusal(res, who, sourceRefused, job, 'retrieve');
    log.debug("Leaving reportServeResult(). The source is refused.");
    return;
  }
  const agentsRefused = AgentRows.resultRefusal(job, who);
  if (agentsRefused) {
    reportApplyRefusal(res, who, agentsRefused, job, 'retrieve');
    log.debug("Leaving reportServeResult(). Not this reader's agents.");
    return;
  }
  if (job.status !== 'completed') {
    reportRetrieveRefused(who, job, 'STS-REPORT-0021');
    reportSend(res, reportHttpStatus('STS-REPORT-0021'),
      'STS-REPORT-0021', 'job_not_ready',
      'That result is not ready.');
    log.debug("Leaving reportServeResult(). Not ready.");
    return;
  }
  // STREAMED A PIECE AT A TIME (#1045): the stored pieces are opened and
  // written one after another, never put together. The FIRST piece is
  // read before a header goes out, so an artifact that is gone, or whose
  // first piece will not open, is still refused (STS-REPORT-0029). Past
  // that the answer is under way. A later piece that fails, or a digest
  // that does not match at the end, DESTROYS the response rather than
  // ending it (STS-REPORT-0051): the client sees a broken transfer, never
  // a short file that looks complete.
  const artifact = await stores.openArtifact(job.id);
  const missing = function (): void {
    reportRetrieveRefused(who, job, 'STS-REPORT-0029');
    reportSend(res, reportHttpStatus('STS-REPORT-0029'),
      'STS-REPORT-0029', 'result_expired',
      'That result is no longer available.');
  };
  if (!artifact || !job.sha256 || artifact.sha256 !== job.sha256) {
    missing();
    log.debug("Leaving reportServeResult(). Missing.");
    return;
  }
  const pieces = artifact.pieces();
  let first: IteratorResult<Buffer>;
  try {
    first = await pieces.next();
  } catch (e: any) {
    log.debug("Caught in reportServeResult(): " + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-REPORT-0051') + 'report: the first ' +
      'stored piece of report ' + job.id + ' is missing or would not open.');
    missing();
    log.debug("Leaving reportServeResult(). First piece.");
    return;
  }
  reportRetrieveOk(who, job);
  const media = job.mediaType || executor.mediaOf(job.format);
  const sent = await reportStreamPieces(res, media,
    'attachment; filename="report.' + reportExtent(job.format) + '"',
    artifact.size, first, pieces, job.sha256);
  if (!sent) {
    log.error(errorCodes.tag('STS-REPORT-0051') + 'report: report ' +
      job.id + ' failed part-way through its download — a piece missing, ' +
      'unopenable, or a digest that does not match — and the response ' +
      'was cut rather than completed.');
  }
  log.debug("Leaving reportServeResult().");
}

/**
 * Writes an artifact's pieces as one 200 answer, waiting for the socket
 * to drain between pieces, hashing as it goes (#1045).
 *
 * @param res - the response
 * @param media - its media type
 * @param attachment - its Content-Disposition
 * @param size - the declared size, or NaN when unknown
 * @param first - the first piece, already read
 * @param rest - the remaining pieces
 * @param sha256 - the digest the whole must have
 * @returns true when it was sent whole; false when it was cut
 */
async function reportStreamPieces(res: any, media: string,
    attachment: string, size: number, first: IteratorResult<Buffer>,
    rest: AsyncIterator<Buffer>, sha256: string): Promise<boolean> {
  log.debug("Entering reportStreamPieces().");
  const crypto = require('../common/crypto');
  const digest = crypto.sha256Digester();
  res.set('Cache-Control', 'no-store');
  res.set('Content-Disposition', attachment);
  if (media.indexOf('charset') >= 0) {
    res.set('Content-Type', media);
  } else {
    res.type(media);
  }
  if (Number.isFinite(size) && size >= 0) {
    res.set('Content-Length', String(size));
  }
  res.status(HttpStatus.OK);
  const drained = function (): Promise<void> {
    return new Promise(function (resolve: () => void): void {
      const done = function (): void {
        res.removeListener('drain', done);
        res.removeListener('close', done);
        resolve();
      };
      res.once('drain', done);
      res.once('close', done);
    });
  };
  let piece = first;
  let sent = 0;
  try {
    while (!piece.done) {
      if (res.destroyed) {
        log.debug("Leaving reportStreamPieces(). Client went away.");
        return true;
      }
      digest.update(piece.value);
      sent += piece.value.length;
      if (!res.write(piece.value)) {
        await drained();
      }
      piece = await rest.next();
    }
  } catch (e: any) {
    log.debug("Caught in reportStreamPieces(): " + ((e && e.message) || e));
    // A later piece missing or unopenable: the caller logs it, and the
    // transfer is cut below.
    res.destroy();
    log.debug("Leaving reportStreamPieces(). A piece failed.");
    return false;
  }
  if (digest.hex() !== sha256 ||
      (Number.isFinite(size) && size >= 0 && sent !== size)) {
    res.destroy();
    log.debug("Leaving reportStreamPieces(). Digest.");
    return false;
  }
  res.end();
  log.debug("Leaving reportStreamPieces().");
  return true;
}

// ---------------------------------------------------------------------------
// WHAT A REQUEST MAY NAME AND HOLD (#1483, `/admin-api`'s #1476 rule). The
// document is the whole of what an operation takes: a query name it does not
// declare, a value its declared type does not hold and a custom header nobody
// defined are refused, after the token and before the operation. The
// operations and their parameters are read from `openapi.ts` once.
// ---------------------------------------------------------------------------
const REPORT_SHAPE_CODES: Record<string, string> = {
  'unknown-parameter': 'STS-REPORT-0056',
  'wrong-type': 'STS-REPORT-0057',
  header: 'STS-REPORT-0058'
};

let reportDeclared: Array<{ method: string; pattern: RegExp;
                            parameters: any[]; operationId: string }> | null =
  null;

function reportDeclaredOperations(): Array<{ method: string; pattern: RegExp;
                                             parameters: any[];
                                             operationId: string }> {
  log.debug("Entering reportDeclaredOperations().");
  if (!reportDeclared) {
    const paths: any = OpenApi.document(new Catalog()).paths;
    const rows: Array<{ method: string; pattern: RegExp;
                        parameters: any[]; operationId: string }> = [];
    Object.keys(paths).forEach(function (template: string): void {
      const pattern = new RegExp('^' + template.replace(/\{[^}]+\}/g,
                                                        '[^/]+') + '$');
      Object.keys(paths[template]).forEach(function (verb: string): void {
        const op = paths[template][verb];
        // A path item's own keys (`parameters`) are not operations.
        rows.push({ method: verb.toUpperCase(), pattern: pattern,
                    parameters: (op && op.parameters) || [],
                    operationId: op && op.operationId
                      ? String(op.operationId) : '' });
      });
    });
    reportDeclared = rows;
  }
  log.debug("Leaving reportDeclaredOperations().");
  return reportDeclared;
}

// The declared parameters of the operation this request is, or null where
// the route is not one of the document's (a path the router answers 404).
function reportParametersOf(req: any, method: string, parts: string[]):
    any[] | null {
  log.debug("Entering reportParametersOf().");
  const path = BASE + (parts.length ? '/' + parts.join('/') : '');
  const row = reportDeclaredOperations().filter(function (one: any): boolean {
    return one.method === method && one.pattern.test(path);
  })[0];
  log.debug("Leaving reportParametersOf(). " + !!row);
  return row ? row.parameters : null;
}

// Refuses a request its operation does not take; true when it did.
function reportShapeRefused(req: any, res: any, method: string,
                            parts: string[]): boolean {
  log.debug("Entering reportShapeRefused().");
  const parameters = reportParametersOf(req, method, parts);
  if (!parameters) {
    log.debug("Leaving reportShapeRefused(). Not a declared operation.");
    return false;
  }
  const shape = RequestHeaders.checkRequest(parameters, req.query || {},
                                            req.headers || {});
  if (shape.ok) {
    log.debug("Leaving reportShapeRefused(). Accepted.");
    return false;
  }
  const code = REPORT_SHAPE_CODES[String(shape.problem)];
  reportSend(res, reportHttpStatus(code), code, 'invalid_query',
    String(shape.sentence));
  log.debug("Leaving reportShapeRefused(). " + shape.problem);
  return true;
}

// ---------------------------------------------------------------------------
// THE EXPENSIVE ACTS AND THEIR BUDGET (#2167, ASVS 5.0.0 2.4.2). An ad hoc
// query or preview (`POST /queries`), a job queued (`POST /jobs`), a saved
// definition run and a result downloaded each read sources or move a file,
// and until this they were bounded only by the ceiling on one ADDRESS and,
// for a job, by how many may RUN at once (`report.maxConcurrentPerSubject`,
// which a run that finishes quickly never meets). So each counts in a bucket
// keyed by the token's subject (`websecurity.subjectActShared()`), of
// `report.actsPerSubject` in `report.actWindowS`, and no more than
// `report.burstActsPerSubject` in `report.burstWindowS` (ASVS 5.0.0 2.4.2's
// human timing: the window budget alone could be spent in one burst). The
// lists, a definition
// read, a job's status and every write that is not one of the four stay
// under the address ceiling only: polling a job's status is what the page
// does while it waits, and it must not spend the budget the download needs.
// The subject is the token's in the realm that issued it, so a service
// administrator reaching another realm's reports spends one budget.
// ---------------------------------------------------------------------------
function reportExpensive(method: string, a: string, b: string,
    c: string): boolean {
  log.debug("Entering reportExpensive().");
  const expensive = (a === 'queries' && !b && method === 'POST') ||
    (a === 'jobs' && !b && method === 'POST') ||
    (a === 'definitions' && !!b && c === 'run' && method === 'POST') ||
    (a === 'jobs' && !!b && c === 'result' && method === 'GET');
  log.debug("Leaving reportExpensive(). " + expensive);
  return expensive;
}

async function reportOverActBudget(req: any, res: any,
    who: any): Promise<boolean> {
  log.debug("Entering reportOverActBudget().");
  const config = require('../common/config');
  const realms = require('../common/realms');
  const websecurity = require('../common/websecurity');
  const Sentence = require('../common/sentence');
  const counted = await websecurity.subjectActShared('report-act', req,
    String(who.realm || realms.currentId()) + '|' + String(who.subject || ''),
    Number(config.value('report.actsPerSubject')),
    Number(config.value('report.actWindowS')), 'STS-REPORT-0062',
    { most: Number(config.value('report.burstActsPerSubject')),
      windowS: Number(config.value('report.burstWindowS')) });
  if (counted.ok) {
    log.debug("Leaving reportOverActBudget(). Within it.");
    return false;
  }
  const seconds = counted.retryAfterS || 1;
  const said = counted.said ||
    Sentence.say('refusals.limits.tooManyActs', { seconds: seconds });
  res.set('Retry-After', String(seconds));
  reportSend(res, HttpStatus.TOO_MANY_REQUESTS, 'STS-REPORT-0062',
             'too_many_requests', String(said),
    { messages: Sentence.messagesOf([said]) });
  log.debug("Leaving reportOverActBudget(). Refused.");
  return true;
}

// Redeems a protected operation, or lets an unprotected one through.
// False means the refusal is already sent. The registry not loading
// refuses every declared operation in the Error shape, including a GET:
// a 503 whose body carried `ok` would not match that schema and the
// checker would turn it into a 500. A registry decision on a protected
// operation is the doors' own shape, sent by the door.
async function reportRedeem(req: any,
    res: ReportAnswering<keyof ReportOps>, who: any,
    row: any): Promise<boolean> {
  log.debug("Entering reportRedeem().");
  if (!row || !row.operationId) {
    log.debug("Leaving reportRedeem(). Not an operation.");
    return true;
  }
  let tx: any = null;
  try {
    tx = require('../common/transactions');
  } catch (err) {
    log.debug("Caught in reportRedeem(): " +
      ((err && err.message) || err));
    reportSend(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
               'transaction_unavailable',
      'The transaction registry could not be reached. Try the same ' +
      'identifier again.');
    log.debug("Leaving reportRedeem(). Not loaded.");
    return false;
  }
  const doors = require('./report_transactions');
  const allowed = await tx.enforce({
    document: 'report', operationId: row.operationId, method: req.method,
    req: req, res: res,
    caller: doors.ReportTransactions.callerOf(res, who),
    refuse: function (response: any, status: number, code: string,
                      errors: any, extra: any): void {
      doors.ReportTransactions.refuse(response, status, code, errors,
        extra);
    }
  });
  log.debug("Leaving reportRedeem(). " + allowed);
  return !!allowed;
}

async function reportRoute(req: any, res: any, who: any): Promise<void> {
  log.debug("Entering reportRoute().");
  const method = reportMethod(req);
  const parts = reportParts(req);
  if (reportShapeRefused(req, res, method, parts)) {
    log.debug("Leaving reportRoute(). Refused its shape.");
    return;
  }
  const a = parts[0] || '';
  const b = parts[1] || '';
  const c = parts[2] || '';
  if (reportExpensive(method, a, b, c) &&
      await reportOverActBudget(req, res, who)) {
    log.debug("Leaving reportRoute(). Over the act budget.");
    return;
  }
  // THE TRANSACTION IDENTIFIER (#2447), after the shape and the act
  // budget. This slice's protected operations are the two probes, which
  // take no body, so redeeming here cannot consume an identifier on a
  // schema refusal. A later decoration of an operation that takes a body
  // must redeem after that body is accepted. A path the document does
  // not name is not redeemed and still 404s below.
  const wanted = BASE + (parts.length ? '/' + parts.join('/') : '');
  const declared = reportDeclaredOperations().filter(function (
      one: any): boolean {
    return one.method === method && one.pattern.test(wanted) &&
      !!one.operationId;
  })[0];
  if (declared && !await reportRedeem(req, res, who, declared)) {
    log.debug("Leaving reportRoute(). The transaction was refused.");
    return;
  }
  if (!a && method === 'GET') {
    reportServeIndex(res);
  } else if (a === 'openapi.json' && !b && method === 'GET') {
    reportServeOpenApi(res);
  } else if (a === 'catalog' && !b && method === 'GET') {
    reportServeCatalog(res, who);
  } else if (a === 'catalog' && b && !c && method === 'GET') {
    reportServeSource(res, who, b);
  } else if (a === 'realms' && !b && method === 'GET') {
    reportServeRealms(res);
  } else if (a === 'groups' && !b && method === 'GET') {
    reportServeGroups(req, res);
  } else if (a === 'signals' && !b && method === 'GET') {
    await reportServeSignals(req, res, who);
  } else if (a === 'announcements' && !b && method === 'GET') {
    reportServeAnnouncements(req, res);
  } else if (a === 'me' && !b && method === 'GET') {
    reportServeMe(res, who);
  } else if (a === 'schedules' && !b && method === 'GET') {
    reportServeSchedules(req, res, who);
  } else if (a === 'queries' && !b && method === 'POST') {
    await reportAcceptQuery(req, res, who, false, null);
  } else if (a === 'definitions' && !b && method === 'GET') {
    reportServeDefinitions(req, res, who);
  } else if (a === 'definitions' && !b && method === 'POST') {
    reportCreateDefinition(req, res, who, '');
  } else if (a === 'definitions' && b && c === 'share' &&
      method === 'POST') {
    reportSharePosted(req, res, who, b);
  } else if (a === 'definitions' && b && c === 'run' &&
      method === 'POST') {
    await reportRunSaved(req, res, who, b);
  } else if (a === 'definitions' && b && !c && method === 'GET') {
    reportServeDefinition(res, who, b);
  } else if (a === 'definitions' && b && !c && method === 'POST') {
    reportCreateDefinition(req, res, who, b);
  } else if (a === 'definitions' && b && !c && method === 'DELETE') {
    reportDeleteDefinition(res, who, b);
  } else if (a === 'jobs' && !b && method === 'GET') {
    reportServeJobs(req, res, who);
  } else if (a === 'jobs' && !b && method === 'POST') {
    await reportAcceptQuery(req, res, who, true, null);
  } else if (a === 'jobs' && b && c === 'cancel' && method === 'POST') {
    reportStopPosted(res, who, b);
  } else if (a === 'jobs' && b && c === 'result' && method === 'GET') {
    await reportServeResult(res, who, b);
  } else if (a === 'jobs' && b && !c && method === 'GET') {
    reportServeJob(res, who, b);
  } else if (a === 'transactions' && b === 'status' && !c &&
      method === 'POST') {
    const doors = require('./report_transactions');
    await doors.ReportTransactions.status(res, who, reportPosted(req));
  } else if (a === 'transactions' && b === 'revoke' && !c &&
      method === 'POST') {
    const doors = require('./report_transactions');
    await doors.ReportTransactions.revoke(res, who, reportPosted(req));
  } else if (a === 'transactions' && b === 'probe' && !c &&
      method === 'POST') {
    const doors = require('./report_transactions');
    doors.ReportTransactions.probe(res);
  } else if (a === 'transactions' && b === 'probe-navigation' && !c &&
      method === 'POST') {
    const doors = require('./report_transactions');
    doors.ReportTransactions.probe(res);
  } else if (a === 'transactions' && !b && method === 'POST') {
    const doors = require('./report_transactions');
    await doors.ReportTransactions.create(req, res, who, reportPosted(req));
  } else {
    reportMissingJob(res, who, null);
  }
  log.debug("Leaving reportRoute().");
}

async function reportRun(req: any, res: any): Promise<void> {
  log.debug("Entering reportRun().");
  try {
    const who = reportAuthenticate(req, res);
    if (who) {
      await reportRoute(req, res, who);
    }
  } catch (err) {
    log.debug("Caught in reportRun(): " + ((err && err.message) || err));
    reportFailed(err, res);
  }
  log.debug("Leaving reportRun().");
}

function reportPerform(req: any, res: any): void {
  log.debug("Entering reportPerform().");
  reportRun(req, res).then(function (): void {
    return undefined;
  }, function (err: any): void {
    reportFailed(err, res);
  });
  log.debug("Leaving reportPerform().");
}

function reportAnswer(req: any, res: any): void {
  log.debug("Entering reportAnswer().");
  reportDispatch(req, res);
  log.debug("Leaving reportAnswer().");
}

function reportDispatch(req: any, res: any): void {
  log.debug("Entering reportDispatch().");
  reportAuthOne(req, res);
  log.debug("Leaving reportDispatch().");
}

function reportAuthOne(req: any, res: any): void {
  log.debug("Entering reportAuthOne().");
  reportAuthTwo(req, res);
  log.debug("Leaving reportAuthOne().");
}

function reportAuthTwo(req: any, res: any): void {
  log.debug("Entering reportAuthTwo().");
  reportAuthThree(req, res);
  log.debug("Leaving reportAuthTwo().");
}

function reportAuthThree(req: any, res: any): void {
  log.debug("Entering reportAuthThree().");
  reportAuthFour(req, res);
  log.debug("Leaving reportAuthThree().");
}

function reportAuthFour(req: any, res: any): void {
  log.debug("Entering reportAuthFour().");
  reportAuthFive(req, res);
  log.debug("Leaving reportAuthFour().");
}

function reportAuthFive(req: any, res: any): void {
  log.debug("Entering reportAuthFive().");
  reportWorkFive(req, res);
  log.debug("Leaving reportAuthFive().");
}

function reportWorkFive(req: any, res: any): void {
  log.debug("Entering reportWorkFive().");
  reportPerform(req, res);
  log.debug("Leaving reportWorkFive().");
}

/**
 * The report API. Routes register on the shared application and answer
 * only through the pad above.
 */
class ReportApi {
  /**
   * Registers every report API route. Each callback only calls
   * `reportAnswer`, which is what keeps the directory walk outside.
   *
   * @param app - the shared express application
   * @returns nothing
   */
  registerRoutes(app: any): void {
    log.debug("Entering registerRoutes().");
    // EVERY ANSWER IS HELD TO ITS MODEL (#1353), before any route answers.
    responseChecks.install(app, BASE, function () {
      return OpenApi.document(new Catalog());
    }, { $ref: '#/components/schemas/Error' });
    app.get(BASE, function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/openapi.json', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/me', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/catalog', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/catalog/:id', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/realms', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/groups', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/signals', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/announcements', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/schedules', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/queries', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.get(BASE + '/definitions', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/definitions', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/definitions/:id/share',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.post(BASE + '/definitions/:id/run',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.get(BASE + '/definitions/:id',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.post(BASE + '/definitions/:id',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.delete(BASE + '/definitions/:id',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.get(BASE + '/jobs', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/jobs', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/jobs/:id/cancel',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.get(BASE + '/jobs/:id/result',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.get(BASE + '/jobs/:id', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/transactions', function (req: any, res: any): void {
      reportAnswer(req, res);
    });
    app.post(BASE + '/transactions/status',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.post(BASE + '/transactions/revoke',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.post(BASE + '/transactions/probe',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    app.post(BASE + '/transactions/probe-navigation',
      function (req: any, res: any): void {
        reportAnswer(req, res);
      });
    log.debug("Leaving registerRoutes().");
  }
}

const reportApi = new ReportApi();

export = {
  registerRoutes: function (app: any): void {
    reportApi.registerRoutes(app);
  },
  realmsView: reportRealmsView,
  // A source as the API publishes it, for the test of its `values` (#1007).
  publicSource: reportPublicSource,
  ownerName: reportOwnerName,
  schedulesView: reportSchedulesView,
  definitionsView: reportDefinitionsView,
  jobsView: reportJobsView,
  // What a request may name and hold (#1483), for its test.
  shapeRefused: reportShapeRefused,
  // The expensive acts and their per-subject budget (#2167), for its test.
  expensive: reportExpensive,
  overActBudget: reportOverActBudget,
  ReportApi: ReportApi,
  streamPieces: reportStreamPieces
};
