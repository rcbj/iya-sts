// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: common/request_budget.ts
// ---------------------------------------------------------------------------
// A ceiling on the requests one address may make in a minute, for everything
// the credential rate limits do not cover (ASVS 5.0.0 2.4.1).
//
// Counted per process, in the front process only: a worker's request has been
// counted already. One map per minute rather than a sweep, so nothing has to
// run in the background, and the map is capped because an attacker chooses how
// many addresses there are. Past the cap new addresses are not counted: the
// ceiling is a brake, and it must not become a way to spend this process's
// memory.
// ---------------------------------------------------------------------------

import config = require('./config');
import errorCodes = require('./error_codes');
import clientAddress = require('./client_address');
import helpers = require('./helpers');
import SurfaceRefusals = require('./surface_refusals');
import HttpStatus = require('./http_status');

import CommonProperties = require('./properties');
const WINDOW_MS = CommonProperties.WINDOW_MS;
const MAX_ADDRESSES = 200000;
const EXEMPT = /^\/healthcheck(?:$|\?)/;

// The refusal on a JSON API, in that API's own error shape (2026-11-16); plain
// text everywhere else, as it always was.
const surfaceRefusals = new SurfaceRefusals({ log: helpers.log });

class RequestBudget {
  private static windowStart = 0;
  private static counts = new Map<string, number>();
  private static told = new Set<string>();

  // Once per address per minute (ASVS 5.0.0 16.3.3): enough to see who was
  // refused, and a flood cannot write a line per request.
  private static noteRefused(address: string): void {
    if (RequestBudget.told.has(address) || RequestBudget.told.size > 1000) {
      return;
    }
    RequestBudget.told.add(address);
    helpers.log.warn(errorCodes.tag('STS-CORE-0172') + 'request ceiling: ' +
                     address + ' is over its requests per minute.');
  }

  // Hot path: every request. No Entering/Leaving pair, which would drown the
  // log.
  static allowed(address: string, limit: number, now: number): boolean {
    if (now - RequestBudget.windowStart >= WINDOW_MS) {
      RequestBudget.windowStart = now;
      RequestBudget.counts = new Map();
      RequestBudget.told = new Set();
    }
    const counts = RequestBudget.counts;
    const seen = counts.get(address);
    if (seen === undefined) {
      if (counts.size < MAX_ADDRESSES) {
        counts.set(address, 1);
      }
      return true;
    }
    counts.set(address, seen + 1);
    return seen < limit;
  }

  // Hot path, as above.
  static middleware() {
    return function requestBudget(req: any, res: any, next: () => void): void {
      const limit = Number(config.value('security.requestsPerAddressPerMinute'));
      if (limit <= 0 || clientAddress.fromFrontProcess(req) ||
          EXEMPT.test(String(req.url || '')) ||
          RequestBudget.allowed(String(clientAddress.clientAddressOf(req)),
                                limit, Date.now())) {
        next();
        return;
      }
      RequestBudget.noteRefused(String(clientAddress.clientAddressOf(req)));
      errorCodes.mark(res, 'STS-CORE-0172');
      res.set('Retry-After', '60');
      if (surfaceRefusals.answer(req, res, 429, 'Too many requests from ' +
                                 'this address. Wait a minute.',
                                 { part: 'request', retryAfterS: 60 })) {
        return;
      }
      // error-code: none — marked three statements up (STS-CORE-0172).
      res.status(HttpStatus.TOO_MANY_REQUESTS).type('text/plain')
        .send('Too many requests from this address.\n');
    };
  }
}

export = RequestBudget;
