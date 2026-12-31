// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: said_once.ts
//
// ===========================================================================
// WHAT IS SAID ONCE ABOUT A STANDING FAULT, AND AGAIN IF IT COMES BACK.
//
// A wrong value on an entry is met at every request, so it is named once per
// owner (an application) and value in each process. `forget()` is told when
// the owner is right again, so the same fault later is said again. Digests
// only, bounded over all owners, and no timer: past the bound one last line
// says that no more are named, until a correction makes room.
//
// A leaf but for the digest. Not `log_interval.ts`, which repeats a line once
// a minute for as long as a fault lasts.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('./config');
import stsCrypto = require('./crypto');

const log = bunyan.createLogger({ name: 'sts-said-once' });
config.registerLogger(log);

class SaidOnce {
  // The digests of what was said, by the digest of whom it is about.
  private readonly said = new Map<string, Set<string>>();
  private count = 0;

  /**
   * Builds an empty record.
   *
   * @param most - how many owner and value pairs are named
   */
  constructor(private readonly most: number) {
    log.debug("Entering SaidOnce.constructor().");
    log.debug("Leaving SaidOnce.constructor().");
  }

  private static digest(what: unknown): string {
    log.debug("Entering SaidOnce.digest().");
    log.debug("Leaving SaidOnce.digest().");
    return stsCrypto.digest('sha256', JSON.stringify(what)).toString('base64');
  }

  /**
   * Says whether a fault is to be named now, and remembers that it was.
   *
   * @param owner - whom it is about, any JSON value
   * @param value - what is wrong, any JSON value
   * @returns `now` when it is to be named, `last` when the line saying that no
   *   more are named is due instead, and '' when nothing is to be said
   */
  due(owner: unknown, value: unknown): 'now' | 'last' | '' {
    log.debug("Entering SaidOnce.due().");
    const whom = SaidOnce.digest(owner);
    const what = SaidOnce.digest(value);
    const held = this.said.get(whom) || new Set<string>();
    if (held.has(what) || this.count > this.most) {
      log.debug("Leaving SaidOnce.due(). Said, or past the bound.");
      return '';
    }
    held.add(what);
    this.said.set(whom, held);
    this.count += 1;
    log.debug("Leaving SaidOnce.due(). Now.");
    return this.count > this.most ? 'last' : 'now';
  }

  /**
   * Forgets what was said about an owner, which is right again. Costs nothing
   * while nothing is remembered.
   *
   * @param owner - the owner, as `due()` was given it
   */
  forget(owner: unknown): void {
    log.debug("Entering SaidOnce.forget().");
    if (!this.count) {
      log.debug("Leaving SaidOnce.forget(). Nothing is held.");
      return;
    }
    const whom = SaidOnce.digest(owner);
    const held = this.said.get(whom);
    if (held) {
      this.said.delete(whom);
      this.count -= held.size;
    }
    log.debug("Leaving SaidOnce.forget().");
  }
}

export = SaidOnce;
