// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk_owed.js
//
// ---------------------------------------------------------------------------
// WHAT IS STILL OWED TO A CHANGE OF A PERSON'S RISK LEVEL (#62 P4): the
// reactions nobody has decided or taken yet.
//
// A change is written with the level that moved, in one transaction, and
// stays until it has been answered: at the person's next standing, or by the
// scheduler's `risk.owed-reactions` job. It is kept in the standing's own
// `actions`, which already says for which assessment each reaction was last
// claimed: `actions.owed.<LEVEL>`, so there are never more than there are
// levels.
//
// **THE SHAPE IS SHARED WITH THE RUST SERVICE** (`sts-store`'s
// `risk/owed.rs`), which reads and writes the same rows (#444): a member is
// added in both or in neither.
//
// Every step is made on the LOCKED row by the functions here, the same ones
// for the postgres driver, `risk_portable.js` and the memory store. They
// change the object they are given and touch no database. Leaf: bunyan only.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'sts-risk-owed',
  level: /** @type {any} */ (process.env.STS_LOG_LEVEL ||
                             process.env.LOG_LEVEL || 'info') });

const OWED = 'owed';

// What a caller does with a change that is owed.
const STEP = Object.freeze({
  // Sets out to take one reaction: once for a change, of every node.
  CLAIM: 'claim',
  // Every reaction is done with: said once, by who writes the audit row.
  REACTED: 'reacted',
  // Nothing is owed any more.
  SETTLE: 'settle'
});

/**
 * Tells whether a value is a plain object rather than null or a list.
 *
 * @param value - anything
 * @returns true for an object
 */
function isObject(value) {
  log.debug("Entering isObject().");
  log.debug("Leaving isObject().");
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/**
 * One change as it is kept, every member present and of its own type.
 *
 * @param one - the change
 * @returns the change
 */
function shaped(one) {
  log.debug("Entering shaped().");
  const text = function (value) {
    return value === null || value === undefined ? '' : String(value);
  };
  const texts = function (value) {
    return (Array.isArray(value) ? value : []).map(String);
  };
  const score = one.score === null || one.score === undefined
    ? NaN : Number(one.score);
  log.debug("Leaving shaped().");
  return {
    claim: text(one.claim), at: Math.trunc(Number(one.at)) || 0,
    username: text(one.username), previous: text(one.previous),
    level: text(one.level), score: Number.isFinite(score) ? score : null,
    signals: texts(one.signals), earlierOnly: one.earlierOnly === true,
    compromiseAnnounced: one.compromiseAnnounced === true,
    assessment: text(one.assessment), claimed: texts(one.claimed),
    reacted: one.reacted === true
  };
}

/**
 * The changes a standing's `actions` say are owed, the oldest first.
 *
 * @param actions - the standing's `actions`
 * @returns the changes
 */
function all(actions) {
  log.debug("Entering all().");
  const held = isObject(actions) && isObject(actions[OWED])
    ? actions[OWED] : {};
  const out = Object.keys(held).filter(function (level) {
    return isObject(held[level]);
  }).map(function (level) {
    return shaped(held[level]);
  }).sort(function (a, b) {
    return a.at - b.at;
  });
  log.debug("Leaving all(). " + out.length + ".");
  return out;
}

/**
 * The change a new standing owes, or null: the level moved to one there are
 * reactions to, about somebody who is named.
 *
 * @param before - the level the row had, '' for none
 * @param s - the standing, `owe` naming who and what the change is about
 * @returns the change, or null
 */
function owes(before, s) {
  log.debug("Entering owes().");
  const level = String(s.level || '');
  const was = before === 'UNSCORED' ? '' : String(before || '');
  if (!s.owe || !s.owe.username || !level || level === 'UNSCORED' ||
      level === was) {
    log.debug("Leaving owes(). Nothing.");
    return null;
  }
  log.debug("Leaving owes().");
  return shaped(Object.assign({}, s.owe, { at: s.updatedAt, level: level,
                                           previous: was }));
}

/**
 * Writes a change into `actions`. One to the same level whose reactions are
 * still owed becomes part of it: what was found then is still known.
 *
 * @param actions - the standing's `actions`, changed in place
 * @param owed - the change, from owes()
 */
function owe(actions, owed) {
  log.debug("Entering owe(). " + owed.level);
  const earlier = all(actions).filter(function (one) {
    return one.level === owed.level && !one.reacted;
  })[0];
  if (earlier) {
    owed.compromiseAnnounced = owed.compromiseAnnounced &&
      earlier.compromiseAnnounced;
    earlier.signals.forEach(function (signal) {
      if (owed.signals.indexOf(signal) < 0) {
        owed.signals.push(signal);
      }
    });
  }
  if (!isObject(actions[OWED])) {
    actions[OWED] = {};
  }
  actions[OWED][owed.level] = owed;
  log.debug("Leaving owe().");
}

/**
 * Makes one step of a change that is owed.
 *
 * @param actions - the standing's `actions`, changed in place
 * @param level - the change's level
 * @param claim - the change's claim
 * @param step - one of STEP
 * @param reaction - the reaction, for STEP.CLAIM
 * @returns true when this caller is the one who made it
 */
function take(actions, level, claim, step, reaction) {
  log.debug("Entering take(). " + step);
  const one = all(actions).filter(function (held) {
    return held.level === level && held.claim === claim;
  })[0];
  if (!one) {
    log.debug("Leaving take(). It is not owed.");
    return false;
  }
  if (step === STEP.SETTLE) {
    delete actions[OWED][level];
    if (!Object.keys(actions[OWED]).length) {
      delete actions[OWED];
    }
    log.debug("Leaving take(). Settled.");
    return true;
  }
  if (step === STEP.CLAIM) {
    if (one.claimed.indexOf(String(reaction)) >= 0) {
      log.debug("Leaving take(). Already claimed.");
      return false;
    }
    one.claimed.push(String(reaction));
    actions[String(reaction)] = claim;
  } else {
    if (one.reacted) {
      log.debug("Leaving take(). Already reacted.");
      return false;
    }
    one.reacted = true;
  }
  actions[OWED][level] = one;
  log.debug("Leaving take().");
  return true;
}

/**
 * The changes owed to people and how each is stepped through, over a
 * standing's `actions`.
 * @namespace
 */
module.exports = { STEP: STEP, all: all, owes: owes, owe: owe, take: take };
