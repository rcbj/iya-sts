// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: common/web_read.ts
//
// ---------------------------------------------------------------------------
// A READ THAT ENDS: with its whole answer, or with an error the page can say.
//
// Every static page awaits its reads before it draws anything, so a read that
// never ended left the shell's "Signing in…" for ever. Two things did that:
//
//   * THE CONNECTION GOES AWAY. A browser, a balancer or this service may end
//     an HTTP/2 connection at any moment, and a request that was on it fails
//     with no answer. A GET may be repeated (RFC 9110 section 9.2.2), so it
//     is sent once more. A POST may have been carried out, and never is.
//   * THE ANSWER STOPS PART-WAY. Chrome sometimes stopped handing a body of
//     several megabytes to the page, and nothing failed (run 44544256231). A
//     read nothing arrives for in SILENCE_MS is given up. IT IS NOT SENT
//     AGAIN BY ITSELF: a person who waited that long is asked.
//
// THE LIMIT IS ON SILENCE, not on the whole read, so a slow line that is
// still delivering is never cut off. It begins again with every piece.
//
// The body is read here, off a clone, so that a failure in the middle of it is
// this read's; the caller reads the response it is handed as it always did.
//
// A `web_` MODULE: it requires nothing, logs nothing (code that runs in a
// browser is exempt from the Entering / Leaving rule), and reaches the
// browser only through the `env` it is handed.
// ---------------------------------------------------------------------------

type Json = any;

/**
 * Reads that end.
 */
class WebRead {

  /** How long nothing may arrive before a read is given up. */
  static readonly SILENCE_MS = 60000;

  /**
   * Sends a request. A GET is answered whole, is sent once more where its
   * connection went away, and is given up where nothing arrives.
   *
   * @param env - the browser's objects: `fetch`, and `readSilenceMs` in a
   *   test
   * @param target - the absolute URL
   * @param init - `fetch()`'s own
   * @param renew - what the second request needs anew, set on `init`: a
   *   DPoP proof is for one request
   * @returns the response
   */
  static async send(env: Json, target: string, init?: Json,
                    renew?: () => Promise<void>): Promise<Json> {
    const asked = init || {};
    if (String(asked.method || 'GET') !== 'GET') {
      return env.fetch(target, asked);
    }
    try {
      return await WebRead.whole(env, target, asked);
    } catch (e) {
      // An abort is the page's own (a switch of account), not a loss.
      if ((e && e.silent) || (asked.signal && asked.signal.aborted)) {
        throw e;
      }
      if (renew) {
        await renew();
      }
      return WebRead.whole(env, target, asked);
    }
  }

  /**
   * One GET with its whole body.
   *
   * @param env - as `send()` takes it
   * @param target - the absolute URL
   * @param init - `fetch()`'s own
   * @returns the response
   * @throws the failure, with `lostRead` the path, and `silent` where
   *   nothing arrived in time
   */
  private static async whole(env: Json, target: string,
                             init: Json): Promise<Json> {
    const limit = Number(env.readSilenceMs) || WebRead.SILENCE_MS;
    const path = target.replace(/^[a-z]+:\/\/[^/]*/i, '').split('?')[0];
    const own = typeof AbortController === 'function'
      ? new AbortController() : null;
    const outer = init.signal;
    const passOn = function (): void {
      if (own) {
        own.abort();
      }
    };
    if (outer && outer.aborted) {
      passOn();
    } else if (outer && outer.addEventListener) {
      outer.addEventListener('abort', passOn);
    }
    let timer: Json = null;
    let giveUp: (e: Json) => void = function () {};
    const silence = new Promise<never>(function (_resolve, reject) {
      giveUp = reject;
    });
    const heard = function (): void {
      clearTimeout(timer);
      timer = setTimeout(function () {
        giveUp(Object.assign(new Error('Nothing arrived from ' + path +
          ' for ' + limit + ' ms.'), { silent: true }));
        passOn();
      }, limit);
    };
    const reading = async function (): Promise<Json> {
      const res = await env.fetch(target,
        own ? Object.assign({}, init, { signal: own.signal }) : init);
      heard();
      if (res && res.body && res.body.getReader && res.clone) {
        const reader = res.clone().body.getReader();
        while (!(await reader.read()).done) {
          heard();
        }
      }
      return res;
    };
    heard();
    try {
      return await Promise.race([reading(), silence]);
    } catch (e) {
      const lost: Json = e instanceof Error ? e : new Error(String(e));
      // A browser's own error may refuse a new member; it is then no named
      // read, and the page says so without the name.
      try {
        lost.lostRead = path;
      } catch {
        return Promise.reject(lost);
      }
      throw lost;
    } finally {
      clearTimeout(timer);
      if (outer && outer.removeEventListener) {
        outer.removeEventListener('abort', passOn);
      }
    }
  }
}

export = WebRead;
