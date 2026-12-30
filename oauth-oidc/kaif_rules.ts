// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_rules.ts
//
// ---------------------------------------------------------------------------
// THE RULES OF THE KINDRED AGENT IDENTITY FRAMEWORK (#3625;
// draft-lundholm-kaif-00) that need no register: what a tier allows, what a
// scope covers, and how far a delegation may go on.
//
// WHERE THE DRAFT SAYS TWO THINGS, rcbj chose (2026-12-29):
//
//   * STANDARD MAY NOT SUB-DELEGATE. Section 4's table gives it a depth of
//     1; section 6 says the parent token MUST be VERIFIED or TRUSTED.
//   * AN AGENT NOBODY RATED IS PROVISIONAL. Section 3.2 defaults to 0.5,
//     and section 4 rates a new agent 0.3.
//
// AND WHERE IT LEAVES A GAP, the stricter reading is taken:
//
//   * THE TIERS' RANGES DO NOT MEET (0.49 and 0.5), so a value between two
//     is of the lower one.
//   * `*` STANDS FOR ONE WHOLE SEGMENT, never for part of one and never for
//     several: `vault:read:*` covers `vault:read:key` and not
//     `vault:read:key:old`. A scope that asks for `*` is covered only by a
//     `*` in that place.
//
// A tier only ever caps. It widens nothing a delegation allows.
//
// A library (rule 3): it registers no route and holds no state.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'sts-kaif-rules',
  level: process.env.LOG_LEVEL || 'info'
});

/** One authorization tier of section 4. */
interface Tier {
  tier: string;
  min: number;
  /** The highest value section 3.6 publishes for it. */
  max: number;
  /** The longest its access token lives, in seconds. */
  ttl: number;
  /** How many agents may act on after the first. */
  depth: number;
}

const TIERS: readonly Tier[] = Object.freeze([
  Object.freeze({ tier: 'PROVISIONAL', min: 0, max: 0.49, ttl: 300,
                  depth: 0 }),
  Object.freeze({ tier: 'STANDARD', min: 0.5, max: 0.69, ttl: 600,
                  depth: 0 }),
  Object.freeze({ tier: 'VERIFIED', min: 0.7, max: 0.89, ttl: 900,
                  depth: 2 }),
  Object.freeze({ tier: 'TRUSTED', min: 0.9, max: 1, ttl: 900, depth: 3 })
]);

const UNRATED = 0;

const VALUE = /^(?:0(?:\.\d{1,4})?|1(?:\.0{1,4})?)$/;

const SEGMENT = /^(?:\*|[^\s:*"\\]+)$/;

/**
 * What a tier allows, what a scope covers and how deep a chain may go.
 */
class KaifRules {
  static readonly TIERS = TIERS;

  /**
   * A stored tier value as a number: 0 to 1 with at most four decimals.
   * None is `UNRATED`. Anything else is null, which allows nothing.
   *
   * @param stored - the agent's value, as its entry holds it
   * @returns the value, or null when it is not one
   */
  static valueOf(stored: unknown): number | null {
    log.debug("Entering KaifRules.valueOf().");
    let out: number | null = null;
    if (stored === undefined || stored === null || stored === '') {
      out = UNRATED;
    } else if ((typeof stored === 'string' || typeof stored === 'number') &&
               VALUE.test(String(stored))) {
      out = Number(stored);
    }
    log.debug("Leaving KaifRules.valueOf(). " + out);
    return out;
  }

  /**
   * The tier a value is of.
   *
   * @param value - 0 to 1
   * @returns the tier, or null for a value outside the range
   */
  static tierOf(value: number | null): Tier | null {
    log.debug("Entering KaifRules.tierOf().");
    let out: Tier | null = null;
    if (typeof value === 'number' && value >= 0 && value <= 1) {
      out = TIERS.filter((one) => value >= one.min).pop() || null;
    }
    log.debug("Leaving KaifRules.tierOf(). " + (out && out.tier));
    return out;
  }

  /**
   * The segments of a scope, or null when it is not one KAIF defines.
   *
   * @param scope - one scope
   * @returns its segments, or null
   */
  private static segments(scope: string): string[] | null {
    log.debug("Entering KaifRules.segments().");
    const out = String(scope).split(':');
    const good = out.every((one) => SEGMENT.test(one));
    log.debug("Leaving KaifRules.segments(). " + good);
    return good ? out : null;
  }

  /**
   * Whether the scopes held cover one asked for: the same scope first, then
   * a pattern, segment by segment.
   *
   * @param held - the scopes held, which may be patterns
   * @param asked - one scope
   * @returns whether it is covered
   */
  static covers(held: string[], asked: string): boolean {
    log.debug("Entering KaifRules.covers().");
    const want = KaifRules.segments(asked);
    const out = !!want && (held.indexOf(asked) >= 0 ||
      held.some(function (one: string): boolean {
        const have = KaifRules.segments(one);
        return !!have && have.length === want.length &&
          have.every((part, i) => part === '*' || part === want[i]);
      }));
    log.debug("Leaving KaifRules.covers(). " + out);
    return out;
  }

  /**
   * Whether two scopes, either of which may be a pattern, have a scope in
   * common. Without the case, as the realm's own lists are compared.
   *
   * @param one - a scope or a pattern
   * @param other - a scope or a pattern
   * @returns whether something is inside both
   */
  static meets(one: string, other: string): boolean {
    log.debug("Entering KaifRules.meets().");
    const a = KaifRules.segments(String(one).toLowerCase());
    const b = KaifRules.segments(String(other).toLowerCase());
    const out = !!a && !!b && a.length === b.length &&
      a.every((part, i) => part === '*' || b[i] === '*' || part === b[i]);
    log.debug("Leaving KaifRules.meets(). " + out);
    return out;
  }

  /**
   * The scopes asked for that something held does not cover.
   *
   * @param held - the scopes held
   * @param asked - the scopes asked for
   * @returns those not covered, in the order asked
   */
  static uncovered(held: string[], asked: string[]): string[] {
    log.debug("Entering KaifRules.uncovered().");
    const out = asked.filter((one) => !KaifRules.covers(held, one));
    log.debug("Leaving KaifRules.uncovered(). " + out.length);
    return out;
  }

  /**
   * The scope held that each scope asked for is inside: itself where it is
   * held, else the first pattern that covers it, else ''.
   *
   * @param held - the scopes held
   * @param asked - the scopes asked for
   * @returns one scope held, or '', for each asked, in order
   */
  static under(held: string[], asked: string[]): string[] {
    log.debug("Entering KaifRules.under().");
    const out = asked.map((one) => held.indexOf(one) >= 0 ? one
      : held.filter((mine) => KaifRules.covers([mine], one))[0] || '');
    log.debug("Leaving KaifRules.under().");
    return out;
  }

  /**
   * The scope held that each scope asked for is inside, by scope, for the
   * policies: they are asked about the scope, and the links about the other.
   *
   * @param held - the scopes held
   * @param asked - the scopes asked for
   * @returns the scope held, by each scope asked for that one covers
   */
  static within(held: string[], asked: string[]): Record<string, string> {
    log.debug("Entering KaifRules.within().");
    const under = KaifRules.under(held, asked);
    const out: Record<string, string> = Object.create(null);
    asked.forEach(function (one, i) {
      if (under[i]) {
        out[one] = under[i];
      }
    });
    log.debug("Leaving KaifRules.within().");
    return out;
  }

  /**
   * When something ends for whoever reads it with a clock that may be off:
   * its own end, or, once that has passed, the end of the tolerance. So
   * nothing lives longer for the tolerance than what it is made from, except
   * where that has ended within it.
   *
   * @param end - when it ends, in seconds
   * @param now - this instant, in seconds
   * @param skew - how many seconds a clock may be off
   * @returns the end to hold to, in seconds
   */
  static endFor(end: number, now: number, skew: number): number {
    log.debug("Entering KaifRules.endFor().");
    log.debug("Leaving KaifRules.endFor().");
    return end > now ? end : end + skew;
  }

  /**
   * How long a token may live: the tier's limit, and never past what it is
   * made from.
   *
   * @param tier - the agent's tier
   * @param now - this instant, in seconds
   * @param ends - when each thing it rests on ends, in seconds
   * @returns the token's lifetime in seconds, 0 when there is none left
   */
  static lifetime(tier: Tier, now: number, ends: number[]): number {
    log.debug("Entering KaifRules.lifetime().");
    const left = ends.map((one) => Math.floor(one - now));
    const least = Math.min(tier.ttl, ...left);
    // NaN is an end that could not be read, which leaves nothing.
    const out = least > 0 ? least : 0;
    log.debug("Leaving KaifRules.lifetime(). " + out);
    return out;
  }

  /**
   * Whether work may go on from one agent's token to another agent
   * (section 6). The parent's tier has to allow it, the new depth has to be
   * within every limit, and nobody acts twice in one chain.
   *
   * @param given - the parent token's `depth` and `maySubDelegate`; `parent`,
   *   the tier of the agent that passes it on;
   *   `limit`, the delegation's own; `chain`, who acted so far; and `agent`,
   *   who would act next
   * @returns the new depth, or why it is refused
   */
  static goesOn(given: { depth: unknown, maySubDelegate: unknown,
      parent: Tier | null, limit: number, chain: string[], agent: string }):
      { ok: true, depth: number } |
      { ok: false, why: 'flag' | 'tier' | 'depth' | 'cycle' } {
    log.debug("Entering KaifRules.goesOn().");
    const depth = Number.isInteger(given.depth) && Number(given.depth) >= 0
      ? Number(given.depth) + 1 : NaN;
    const parent = given.parent;
    let why: '' | 'flag' | 'tier' | 'depth' | 'cycle' = '';
    if (given.maySubDelegate !== true) {
      why = 'flag';
    } else if (!parent || parent.depth < 1) {
      why = 'tier';
    } else if (!(depth <= Math.min(parent.depth, given.limit))) {
      why = 'depth';
    } else if (!given.agent || given.chain.indexOf(given.agent) >= 0) {
      why = 'cycle';
    }
    log.debug("Leaving KaifRules.goesOn(). " + (why || depth));
    return why ? { ok: false, why: why } : { ok: true, depth: depth };
  }
}

export = KaifRules;
