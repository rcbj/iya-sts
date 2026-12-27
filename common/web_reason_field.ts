// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_reason_field.ts
//
// ---------------------------------------------------------------------------
// THE REASON FOR AN ACT, CHOSEN FROM A LIST (#3322): the one control of the
// console and the portal wherever an act takes a reason in words. The list has
// the usual reasons for that kind of act, and "Other" opens a text box.
//
// NOTHING IS CHOSEN BEFOREHAND. The record would then say something that
// nobody said.
//
// WHAT IS SENT, AND STORED, IS ONE TEXT: the field `reason` an operation has
// always taken. A chosen reason is its English sentence from `SENTENCES`,
// whatever language the page is in, so that a record reads alike for everybody
// and for a reader of the audit log. `said()` shows such a sentence in the
// page's language. A sentence that was stored is found by its words, so one
// here is never reworded: add another.
//
// A CERTIFICATE'S REVOCATION REASON IS NOT ONE OF THESE. It is a code of
// RFC 5280, and the pages that ask for one have their own list.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import WebMask = require('./web_mask');

type Json = any;

/** What `control()` is told of one form. */
interface ReasonOptions {
  // What the reason is posted as, where that is not `reason`.
  name?: string;
  // The id of the list, for a label elsewhere.
  id?: string;
  // The longest text the operation takes.
  max: number;
  // Whether the act is refused without a reason.
  required?: boolean;
  // What the field held when the page was drawn again.
  held?: string;
}

const OTHER = 'other';

const SENTENCES: Record<string, string> = Object.freeze({
  reviewed: 'It was reviewed and approved.',
  testing: 'It is being tested.',
  needed: 'It is needed for work.',
  unexpected: 'It behaves in an unexpected way.',
  investigating: 'It is being investigated.',
  away: 'The person responsible is away.',
  maintenance: 'Maintenance is under way.',
  notNow: 'It is not needed at the moment.',
  investigated: 'It was investigated, and no problem was found.',
  corrected: 'The problem was corrected.',
  byMistake: 'The earlier action was a mistake.',
  tooMuch: 'It may do more than it needs to.',
  notNeeded: 'It is no longer needed.',
  replaced: 'It was replaced by another one.',
  personLeft: 'The person responsible has left.',
  projectEnded: 'The project has ended.',
  compromised: 'Somebody else may have control of it.',
  reported: 'Somebody reported a problem.',
  roleChanged: 'The person has a different role now.',
  notExpected: 'I did not expect this request.',
  wrongDetails: 'The details of the request are wrong.',
  notAllowed: 'Our rules do not allow this.',
  moreNeeded: 'More information is needed first.',
  lost: 'It was lost.',
  stolen: 'It was stolen.',
  found: 'It was found again.',
  reset: 'It was erased and set up again.',
  checked: 'It was checked by hand.',
  outdated: 'Its software is out of date.',
  policyMissing: 'A required protection is missing on it.'
});

// The reasons for each kind of act, in the order they are offered. A realm's
// own reasons, if there are ever any, are added to these.
const KINDS: Record<string, readonly string[]> = Object.freeze({
  start: ['reviewed', 'testing', 'needed'],
  pause: ['unexpected', 'investigating', 'away', 'maintenance', 'notNow'],
  resume: ['investigated', 'corrected', 'needed', 'byMistake'],
  limit: ['tooMuch', 'unexpected', 'investigating'],
  end: ['notNeeded', 'replaced', 'personLeft', 'projectEnded',
    'compromised'],
  withdraw: ['notNeeded', 'roleChanged', 'tooMuch', 'unexpected',
    'byMistake'],
  isolate: ['compromised', 'unexpected', 'investigating', 'reported'],
  hold: ['unexpected', 'investigating', 'away', 'personLeft',
    'compromised'],
  review: ['reviewed', 'tooMuch', 'notNeeded', 'roleChanged'],
  assess: ['unexpected', 'reported', 'investigated', 'checked'],
  refuse: ['notExpected', 'wrongDetails', 'notAllowed', 'moreNeeded',
    'notNeeded'],
  compliance: ['checked', 'outdated', 'policyMissing', 'corrected'],
  deviceLost: ['lost', 'stolen', 'compromised', 'investigating'],
  deviceBack: ['found', 'reset', 'investigated', 'byMistake'],
  tokenBack: ['found', 'byMistake', 'investigated'],
  // Why an event stream is paused, stopped or started again, for whoever
  // receives it.
  stream: ['maintenance', 'investigating', 'unexpected', 'testing',
    'corrected', 'notNeeded'],
  // Why a security event is sent (CAEP and RISC): for the receiver's
  // administrators and for the person it is about.
  signal: ['testing', 'reported', 'unexpected', 'investigating',
    'compromised', 'lost', 'stolen', 'roleChanged', 'personLeft',
    'corrected'],
  signalPerson: ['reported', 'investigating', 'maintenance', 'lost', 'stolen',
    'roleChanged', 'corrected']
});

// The kind each act on an agent, a delegation or a hold is.
const ACTS: Record<string, string> = Object.freeze({
  activate: 'start', suspend: 'pause', unrestrict: 'resume',
  restrict: 'limit', expire: 'end', revoke: 'end', terminate: 'end',
  quarantine: 'isolate', compromise: 'isolate', releaseQuarantine: 'resume',
  clearCompromise: 'resume', place: 'hold', restore: 'resume'
});

/**
 * The reason for an act: a list, and a text for any other. A static utility
 * class.
 */
class ReasonField {
  static readonly SENTENCES = SENTENCES;
  static readonly KINDS = KINDS;
  static readonly ACTS = ACTS;

  /**
   * The control's rules, which the console's stylesheet and the portal's both
   * take: a list is as wide as its longest reason, in some languages wider
   * than the cell it stands in. In a table it has a width of its own, and
   * what is round that table scrolls where the table is still too wide.
   */
  static readonly CSS =
    '.reason-field{display:inline-flex;flex-wrap:wrap;gap:4px;' +
    'max-width:100%;vertical-align:middle}' +
    '.reason-field>select,.reason-field>input{min-width:0;max-width:100%}' +
    '.formrow>:has(.reason-field){min-width:0;max-width:100%}' +
    'td .reason-field{width:11rem}' +
    'td .reason-field>select,td .reason-field>input{width:100%;' +
    'box-sizing:border-box}' +
    ':has(>table td .reason-field){overflow-x:auto;max-width:100%}';

  /**
   * The key of a stored reason that is one of the usual ones.
   *
   * @param text - the reason as it is stored
   * @returns its key, or ''
   */
  static keyOf(text: unknown): string {
    const said = String(text || '').trim();
    return Object.keys(SENTENCES).filter((key: string): boolean =>
      SENTENCES[key] === said)[0] || '';
  }

  /**
   * A stored reason, in the page's language where it is a usual one.
   *
   * @param text - the reason as it is stored
   * @param t - the translator
   * @returns the words, as text
   */
  static said(text: unknown, t: Json): string {
    const key = ReasonField.keyOf(text);
    return key ? t.text('reasons.' + key) : String(text || '');
  }

  /**
   * The control for one act. The caller writes the label.
   *
   * @param kind - the kind of act, one of `KINDS`, or an act of `ACTS`
   * @param t - the translator
   * @param options - the id, the length, and what the field held
   * @returns the HTML
   */
  static control(kind: string, t: Json, options: ReasonOptions): string {
    const esc = WebMask.esc;
    const held = String(options.held || '');
    const keys = KINDS[kind] || KINDS[ACTS[kind]];
    const key = keys.indexOf(ReasonField.keyOf(held)) >= 0
      ? ReasonField.keyOf(held) : (held ? OTHER : '');
    const name = esc(options.name || 'reason');
    const option = (value: string, said: string): string =>
      '<option value="' + value + '"' + (value === key ? ' selected' : '') +
      '>' + t.html('reasons.' + said) + '</option>';
    return '<span class="reason-field"><select data-reason="' +
      (options.required ? 'required' : '') +
      '" data-field="' + name + '"' +
      (options.id ? ' id="' + esc(options.id) + '"' : '') +
      (options.required ? ' required' : '') + '>' + option('', 'choose') +
      keys.map((one: string): string => option(one, one)).join('') +
      option(OTHER, OTHER) + '</select>' +
      '<input type="text" name="' + name + '" size="40" maxlength="' +
      options.max + '" autocomplete="off" ' +
      'aria-label="' + esc(t.text('reasons.otherText')) + '" placeholder="' +
      esc(t.text('reasons.otherText')) + '" value="' + esc(held) + '"' +
      (key === OTHER ? (options.required ? ' required' : '') : ' hidden') +
      '></span>';
  }

  private static lists(doc: Json): Json[] {
    const all: Json[] = doc && doc.querySelectorAll ? Array.prototype.slice
      .call(doc.querySelectorAll('select[data-reason]')) : [];
    return all.filter((list: Json): boolean => !!list.form &&
      !!ReasonField.textOf(list));
  }

  // The text a list is of. A form can have several.
  private static textOf(list: Json): Json {
    return list.form.elements[list.getAttribute('data-field') || 'reason'];
  }

  // Shows the text box for "Other", and asks for it only there: a box that
  // is hidden and required would hold the form without saying why.
  private static show(list: Json): void {
    const field = ReasonField.textOf(list);
    const open = list.value === OTHER;
    field.hidden = !open;
    field.required = open && list.getAttribute('data-reason') === 'required';
  }

  /**
   * Makes every list say what its field holds, for a page whose forms were
   * filled again.
   *
   * @param doc - the document
   */
  static names(doc: Json): void {
    ReasonField.lists(doc).forEach(function (list: Json): void {
      const held = String(ReasonField.textOf(list).value || '');
      const key = ReasonField.keyOf(held);
      const offered = Array.prototype.some.call(list.options,
        (one: Json): boolean => !!key && one.value === key);
      if (held) {
        list.value = offered ? key : OTHER;
      }
      ReasonField.show(list);
    });
  }

  /**
   * Wires every such list of a drawn page.
   *
   * @param doc - the document
   * @returns how many were wired
   */
  static wire(doc: Json): number {
    const lists = ReasonField.lists(doc);
    lists.forEach(function (list: Json): void {
      list.addEventListener('change', function (): void {
        const field = ReasonField.textOf(list);
        field.value = SENTENCES[list.value] || '';
        ReasonField.show(list);
        if (!field.hidden) {
          field.focus();
        }
      });
    });
    ReasonField.names(doc);
    return lists.length;
  }
}

export = ReasonField;
