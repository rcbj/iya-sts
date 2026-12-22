// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: http_status.ts
//
// ---------------------------------------------------------------------------
// THE HTTP STATUS CODES, EACH BY THE NAME RFC 9110 GIVES IT.
//
// A response's status was a bare number at the call: `res.status(404)`,
// `writeHead(302)`, a comparison against `status` or `statusCode`, an
// object property `status: 201`, an assertion of that property, and the
// argument of a function whose parameter is named `status`. The number is
// what the wire carries. The name is what a reader needs, and it has to be
// the same name at every one of those places or they drift apart.
//
// THE TABLE IS RFC 9110 SECTION 15, PLUS THREE EXTENSIONS THIS SERVICE
// ACTUALLY RETURNS OR BRANCHES ON: 429 (RFC 6585), 507 (RFC 4918) and 508
// (RFC 5842). A code the registry leaves out is how a new response goes
// back to being a bare number, so the deprecated 305 is here too. 306 and
// 418 are not registered by RFC 9110 and are not here.
//
// A comparison that only asks whether a number is inside the three-digit
// status range stays numeric (`status < 100`, `status > 999`, SCIM's
// `status <= 599`). Those are the edges of the range, not a response.
//
// A STATIC UTILITY CLASS WITH NO METHODS AND NO REQUIRE. Nothing here is
// called, so there is no Entering/Leaving pair. A browser bundle may import
// it: a `web_*.ts` module otherwise requires only other `web_*.ts`, and
// this file pulls nothing of the server in with it.
// ---------------------------------------------------------------------------

/**
 * The HTTP status codes this service returns and branches on, by name.
 *
 * A static utility class. It holds no state and takes no dependencies.
 */
export = class HttpStatus {
  // Informational (RFC 9110 section 15.2).
  /** 100 Continue. */
  static readonly CONTINUE = 100;

  /** 101 Switching Protocols. */
  static readonly SWITCHING_PROTOCOLS = 101;

  // Successful (RFC 9110 section 15.3).
  /** 200 OK. */
  static readonly OK = 200;

  /** 201 Created. */
  static readonly CREATED = 201;

  /** 202 Accepted. */
  static readonly ACCEPTED = 202;

  /** 203 Non-Authoritative Information. */
  static readonly NON_AUTHORITATIVE_INFORMATION = 203;

  /** 204 No Content. */
  static readonly NO_CONTENT = 204;

  /** 205 Reset Content. */
  static readonly RESET_CONTENT = 205;

  /** 206 Partial Content. */
  static readonly PARTIAL_CONTENT = 206;

  // Redirection (RFC 9110 section 15.4). 305 is deprecated and kept so a
  // caller does not reintroduce the number beside a hole in the table.
  /** 300 Multiple Choices. */
  static readonly MULTIPLE_CHOICES = 300;

  /** 301 Moved Permanently. */
  static readonly MOVED_PERMANENTLY = 301;

  /** 302 Found. */
  static readonly FOUND = 302;

  /** 303 See Other. */
  static readonly SEE_OTHER = 303;

  /** 304 Not Modified. */
  static readonly NOT_MODIFIED = 304;

  /** 305 Use Proxy. Deprecated by RFC 9110. */
  static readonly USE_PROXY = 305;

  /** 307 Temporary Redirect. */
  static readonly TEMPORARY_REDIRECT = 307;

  /** 308 Permanent Redirect. */
  static readonly PERMANENT_REDIRECT = 308;

  // Client error (RFC 9110 section 15.5).
  /** 400 Bad Request. */
  static readonly BAD_REQUEST = 400;

  /** 401 Unauthorized. */
  static readonly UNAUTHORIZED = 401;

  /** 402 Payment Required. */
  static readonly PAYMENT_REQUIRED = 402;

  /** 403 Forbidden. */
  static readonly FORBIDDEN = 403;

  /** 404 Not Found. */
  static readonly NOT_FOUND = 404;

  /** 405 Method Not Allowed. */
  static readonly METHOD_NOT_ALLOWED = 405;

  /** 406 Not Acceptable. */
  static readonly NOT_ACCEPTABLE = 406;

  /** 407 Proxy Authentication Required. */
  static readonly PROXY_AUTHENTICATION_REQUIRED = 407;

  /** 408 Request Timeout. */
  static readonly REQUEST_TIMEOUT = 408;

  /** 409 Conflict. */
  static readonly CONFLICT = 409;

  /** 410 Gone. */
  static readonly GONE = 410;

  /** 411 Length Required. */
  static readonly LENGTH_REQUIRED = 411;

  /** 412 Precondition Failed. */
  static readonly PRECONDITION_FAILED = 412;

  /** 413 Content Too Large. */
  static readonly CONTENT_TOO_LARGE = 413;

  /** 414 URI Too Long. */
  static readonly URI_TOO_LONG = 414;

  /** 415 Unsupported Media Type. */
  static readonly UNSUPPORTED_MEDIA_TYPE = 415;

  /** 416 Range Not Satisfiable. */
  static readonly RANGE_NOT_SATISFIABLE = 416;

  /** 417 Expectation Failed. */
  static readonly EXPECTATION_FAILED = 417;

  /** 421 Misdirected Request. */
  static readonly MISDIRECTED_REQUEST = 421;

  /** 422 Unprocessable Content. */
  static readonly UNPROCESSABLE_CONTENT = 422;

  /** 426 Upgrade Required. */
  static readonly UPGRADE_REQUIRED = 426;

  // 429 is RFC 6585, not RFC 9110 section 15. The limiters return it.
  /** 429 Too Many Requests (RFC 6585). */
  static readonly TOO_MANY_REQUESTS = 429;

  // Server error (RFC 9110 section 15.6).
  /** 500 Internal Server Error. */
  static readonly INTERNAL_SERVER_ERROR = 500;

  /** 501 Not Implemented. */
  static readonly NOT_IMPLEMENTED = 501;

  /** 502 Bad Gateway. */
  static readonly BAD_GATEWAY = 502;

  /** 503 Service Unavailable. */
  static readonly SERVICE_UNAVAILABLE = 503;

  /** 504 Gateway Timeout. */
  static readonly GATEWAY_TIMEOUT = 504;

  /** 505 HTTP Version Not Supported. */
  static readonly HTTP_VERSION_NOT_SUPPORTED = 505;

  // 507 is RFC 4918 (WebDAV). A full directory or upload store returns it.
  /** 507 Insufficient Storage (RFC 4918). */
  static readonly INSUFFICIENT_STORAGE = 507;

  // 508 is RFC 5842. A cell hop that has already been seen returns it.
  /** 508 Loop Detected (RFC 5842). */
  static readonly LOOP_DETECTED = 508;
};
