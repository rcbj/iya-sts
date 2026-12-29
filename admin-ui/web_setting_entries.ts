// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: web_setting_entries.ts
//
// ---------------------------------------------------------------------------
// A SETTING THAT IS A LIST, DRAWN AS CONTROLS (#3256).
//
// Two kinds of list were a text box holding commas:
//
//   * a list of PAIRS — `risk.signalFactors` is `signal=factor,…` — whose row
//     in `common/config.js` declares `entries`: the separator, the sign
//     between the halves, and what each half is. Drawn as one line per pair,
//     with Remove, and Add under them.
//   * a choice from a CLOSED SET with no order (`csvValues` and not
//     `ordered`), drawn as a check box per value. The ordered ones are
//     `SettingsForms.orderedChoiceControl()`'s.
//
// NOTHING ABOUT THE SETTING CHANGES: its value is the same text, and its
// check is the server's alone. The form's fields are folded back into that
// text by `fold()`, which the server calls before the check
// (`AdminActions.foldListFields()`). The fold refuses only what the text
// could not carry: a separator or a sign typed inside a half would come back
// as another entry, or as another meaning.
//
// WHAT AN EDITOR CANNOT READ IT KEEPS. A pair with no sign, a class outside
// the set, a factor that is no number: drawn as it is stored, in one box, and
// sent back as it is.
//
// The fields of a list of pairs are `<key>.entries` (the marker) and, per
// line n, `<key>.entry.<n>.key` with `.value`, or `.flag.<value>` for check
// boxes, or `.raw`. Those of a set are `<key>.boxes`, whose value is the
// stored text (it holds the order), and `<key>.box.<value>`. A form with no
// marker leaves the setting alone; a marker and nothing else is an empty
// list.
//
// A static utility class. It runs in a browser too, so it logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');

type Json = any;

const NUMBER = /^\d+(\.\d+)?$/;

// DRAWS A LINE'S KEY WITH A SEARCH, for a list of pairs whose key names
// something (#3524): given the line's number, the key and ` disabled` or
// nothing, the key's half as HTML. `SettingsForms.row()` hands one over for
// the settings `XacmlFields.ofEntryKey()` names; this file draws no search
// itself, so any list of pairs can be given one.
type KeyCell = (n: number, key: string, off: string) => string;

/**
 * Draws, wires and folds the settings that are lists.
 */
class SettingEntries {
  /**
   * Whether a described setting is a list of pairs.
   *
   * @param setting - the described setting
   * @returns true when its row declares `entries`
   */
  static isPairs(setting: Json): boolean {
    return !!(setting && setting.entries && setting.entries.key &&
              setting.entries.value);
  }

  /**
   * Whether a described setting is an unordered choice from a closed set.
   *
   * @param setting - the described setting
   * @returns true when it is drawn as check boxes
   */
  static isBoxes(setting: Json): boolean {
    return !!setting && setting.type === 'csv' && !setting.ordered &&
      Array.isArray(setting.csvValues);
  }

  /**
   * The entries of a stored text, blanks dropped.
   *
   * @param text - the text
   * @param separator - `,`, or a space for any white space
   * @returns the entries
   */
  static split(text: string, separator: string): string[] {
    return String(text || '')
      .split(separator === ' ' ? /\s+/ : separator)
      .map(function (one) { return one.trim(); })
      .filter(function (one) { return one !== ''; });
  }

  /**
   * One stored entry as its halves, or as `raw` where the editor cannot
   * read it.
   *
   * @param entry - the entry's text
   * @param decl - the row's `entries`
   * @returns `{ key, value }`, or `{ raw }`
   */
  static read(entry: string, decl: Json): Json {
    const raw = { raw: entry };
    const cut = entry.indexOf(decl.sign);
    const key = (cut < 0 ? entry : entry.slice(0, cut)).trim();
    const value = cut < 0 ? ''
      : entry.slice(cut + decl.sign.length).trim();
    if (!key || (value === '' && !decl.value.optional)) {
      return raw;
    }
    if (decl.sign !== '=' && value.indexOf(decl.sign) >= 0) {
      return raw;
    }
    if (value !== '' && !SettingEntries.valueReads(value, decl.value)) {
      return raw;
    }
    return { key: key, value: value };
  }

  /**
   * Whether a value is one its control can show.
   *
   * @param value - the text after the sign
   * @param half - the value's declaration
   * @returns whether the control holds it
   */
  static valueReads(value: string, half: Json): boolean {
    if (half.kind === 'choice') {
      return half.values.indexOf(value) >= 0;
    }
    if (half.kind === 'number') {
      return NUMBER.test(value) && Number(value) > Number(half.above || 0);
    }
    if (half.kind === 'flags') {
      return value.split(',').every(function (one) {
        return half.values.indexOf(one.trim()) >= 0;
      });
    }
    return true;
  }

  /**
   * Which entries have no effect, another having the same key.
   *
   * @param entries - the entries read
   * @param decl - the row's `entries`; `repeated` says which one counts
   * @returns one boolean per entry
   */
  static withoutEffect(entries: Json[], decl: Json): boolean[] {
    return entries.map(function (one, n) {
      if (one.raw !== undefined || decl.repeated === 'all') {
        return false;
      }
      const others = decl.repeated === 'first' ? entries.slice(0, n)
                                               : entries.slice(n + 1);
      return others.some(function (other) {
        return other.key === one.key;
      });
    });
  }

  // ONE LINE. Its controls are named by its number, and so is what a screen
  // reader says of it.
  /**
   * Draws one entry.
   *
   * @param key - the setting's key
   * @param n - the entry's number, from 1
   * @param entry - `{ key, value }` or `{ raw }`
   * @param setting - the described setting
   * @param idle - whether the entry has no effect
   * @param t - the page's translator
   * @param keyCell - optional; draws the key with its search
   * @returns the line as HTML
   */
  static line(key: string, n: number, entry: Json, setting: Json,
              idle: boolean, t: Json, keyCell?: KeyCell): string {
    const decl = setting.entries;
    const off = setting.editable ? '' : ' disabled';
    const name = key + '.entry.' + n + '.';
    const listId = 'cfg-list-' + key.replace(/\./g, '-');
    const field = function (label: string, control: string): string {
      return '<label class="cfg-half"><span>' + kit.esc(label) + '</span>' +
        control + '</label>';
    };
    let halves = '';
    if (entry.raw !== undefined) {
      halves = field(t.text('consoleSettings.entries.asStored'),
        '<input type="text" name="' + kit.esc(name + 'raw') + '" value="' +
        kit.esc(entry.raw) + '"' + off + '>') +
        '<span class="note">' + t.html('consoleSettings.entries.unread') +
        '</span>';
    } else {
      halves = (keyCell ? keyCell(n, String(entry.key), off)
        : field(decl.key.label, '<input type="text" name="' +
          kit.esc(name + 'key') + '" value="' + kit.esc(entry.key) + '"' +
          (Array.isArray(decl.key.suggestions)
            ? ' list="' + kit.esc(listId) + '"' : '') +
          ' autocomplete="off"' + off + '>')) +
        SettingEntries.valueControl(name, entry, decl.value, off, field, t) +
        (idle ? '<span class="note cfg-idle">' +
          (decl.repeated === 'first'
            ? t.html('consoleSettings.entries.laterIdle')
            : t.html('consoleSettings.entries.earlierIdle')) + '</span>'
          : '');
    }
    return '<li class="cfg-entry" data-entry="' + n + '" role="group" ' +
      'aria-label="' + kit.esc(t.text('consoleSettings.entries.entry',
        { n: String(n) })) + '">' + halves +
      '<button type="button" class="secondary" data-entry-remove="1" ' +
      'aria-label="' + kit.esc(t.text('consoleSettings.entries.removeEntry',
        { n: String(n) })) + '"' + off + '>' +
      t.html('consoleSettings.entries.remove') + '</button></li>';
  }

  /**
   * Draws the control of an entry's second half.
   *
   * @param name - the names' beginning
   * @param entry - the entry
   * @param half - the value's declaration
   * @param off - ` disabled`, or nothing
   * @param field - draws a control under its label
   * @param t - the page's translator
   * @returns the control as HTML
   */
  static valueControl(name: string, entry: Json, half: Json, off: string,
                      field: (label: string, control: string) => string,
                      t: Json): string {
    const value = String(entry.value || '');
    if (half.kind === 'flags') {
      const held = value.split(',').map(function (one) {
        return one.trim();
      });
      return '<fieldset class="cfg-half cfg-flags"><legend>' +
        kit.esc(half.label) + '</legend>' +
        half.values.map(function (one: string) {
          return '<label class="cfg-box"><input type="checkbox" name="' +
            kit.esc(name + 'flag.' + one) + '" value="1"' +
            (held.indexOf(one) >= 0 ? ' checked' : '') + off + '> <code>' +
            kit.esc(one) + '</code></label>';
        }).join('') + '</fieldset>';
    }
    if (half.kind === 'choice') {
      return field(half.label, '<select name="' + kit.esc(name + 'value') +
        '"' + off + '>' + (value === '' || half.optional
          ? '<option value="">' + t.html('consoleSettings.entries.choose') +
            '</option>' : '') +
        half.values.map(function (one: string) {
          return '<option value="' + kit.esc(one) + '"' +
            (one === value ? ' selected' : '') + '>' + kit.esc(one) +
            '</option>';
        }).join('') + '</select>');
    }
    if (half.kind === 'number') {
      return field(half.label + (half.unit ? ' (' + half.unit + ')' : ''),
        '<input type="number" step="any" min="0" name="' +
        kit.esc(name + 'value') + '" value="' + kit.esc(value) + '"' + off +
        '>');
    }
    return field(half.label + (half.optional
      ? ' ' + t.text('consoleSettings.entries.optional') : ''),
      '<input type="text" name="' + kit.esc(name + 'value') + '" value="' +
      kit.esc(value) + '" autocomplete="off"' + off + '>');
  }

  // A BLANK LINE IS DRAWN LAST, hidden and disabled, so it posts nothing. It
  // is what Add copies.
  /**
   * Draws a list of pairs.
   *
   * @param setting - the described setting
   * @param id - the id its label names: the Add button's, which is always
   *   there
   * @param t - the page's translator
   * @param keyCell - optional; draws each line's key with its search
   * @returns the control as HTML
   */
  static pairsControl(setting: Json, id: string, t: Json,
                      keyCell?: KeyCell): string {
    const key = String(setting.key);
    const decl = setting.entries;
    const entries = SettingEntries.split(setting.text, decl.separator)
      .map(function (one) {
        return SettingEntries.read(one, decl);
      });
    const idle = SettingEntries.withoutEffect(entries, decl);
    const off = setting.editable ? '' : ' disabled';
    const blank = setting.editable
      ? SettingEntries.line(key, entries.length + 1, { key: '', value: '' },
        Object.assign({}, setting, { editable: false }), false, t, keyCell)
        .replace('<li ', '<li hidden data-entry-blank="1" ') : '';
    return '<div class="cfg-entries" data-entries="' + kit.esc(key) + '">' +
      '<input type="hidden" name="' + kit.esc(key + '.entries') +
      '" value="1"' + off + '>' +
      '<p class="note" data-entries-none="1"' +
      (entries.length ? ' hidden' : '') + '>' +
      t.html('consoleSettings.entries.none') + '</p><ol>' +
      entries.map(function (one, n) {
        return SettingEntries.line(key, n + 1, one, setting, idle[n], t,
                                   keyCell);
      }).join('') + blank + '</ol>' +
      (Array.isArray(decl.key.suggestions)
        ? '<datalist id="' + kit.esc('cfg-list-' + key.replace(/\./g, '-')) +
          '">' + decl.key.suggestions.map(function (one: string) {
            return '<option value="' + kit.esc(one) + '"></option>';
          }).join('') + '</datalist>' : '') +
      '<button type="button" class="secondary" data-entry-add="1" id="' +
      kit.esc(id) + '"' + off + '>' + t.html('consoleSettings.entries.add') +
      '</button></div>';
  }

  // A SECOND SPELLING A READER ALSO TAKES (`csvAliases`: SSF's `push`, an
  // event type's URI) gets a box only while it is stored: offered beside the
  // first, it would look like another value. So does a value outside the
  // set, which the server refuses on a save and an administrator unticks.
  /**
   * Draws an unordered choice from a closed set.
   *
   * @param setting - the described setting
   * @param id - the first box's id
   * @param t - the page's translator
   * @returns the control as HTML
   */
  static boxesControl(setting: Json, id: string, t: Json): string {
    const key = String(setting.key);
    const held = SettingEntries.split(setting.text, ',');
    const aliases = setting.csvAliases || [];
    const offered = setting.csvValues.filter(function (one: string) {
      return aliases.indexOf(one) < 0 || held.indexOf(one) >= 0;
    });
    const outside = held.filter(function (one, n) {
      return setting.csvValues.indexOf(one) < 0 && held.indexOf(one) === n;
    });
    const notes = setting.csvValueNotes || {};
    const off = setting.editable ? '' : ' disabled';
    return '<fieldset class="cfg-boxes"><legend class="note">' +
      t.html('consoleSettings.boxes.legend') + '</legend>' +
      '<input type="hidden" name="' + kit.esc(key + '.boxes') + '" value="' +
      kit.esc(held.join(',')) + '"' + off + '>' +
      offered.concat(outside).map(function (one: string, n: number) {
        return '<label class="cfg-box"><input type="checkbox" name="' +
          kit.esc(key + '.box.' + one) + '" value="1"' +
          (n === 0 ? ' id="' + kit.esc(id) + '"' : '') +
          (held.indexOf(one) >= 0 ? ' checked' : '') + off + '> <code>' +
          kit.esc(one) + '</code>' +
          (outside.indexOf(one) >= 0
            ? ' <span class="note">' +
              t.html('consoleSettings.boxes.outside') + '</span>'
            : notes[one] ? ' <span class="note">' + kit.esc(notes[one]) +
              '</span>' : '') + '</label>';
      }).join('') + '</fieldset>';
  }

  // -------------------------------------------------------------------------
  // THE FOLD. It runs on the server, on fields anybody may post.
  // -------------------------------------------------------------------------
  /**
   * Folds the fields of every list in a posted form into its setting's text.
   *
   * @param body - the posted fields, changed in place
   * @param settingOf - a described setting by its key, or null
   * @returns why a line was refused, or '' where all of them were folded; on
   *   a refusal nothing of the form may be saved
   */
  static fold(body: Json, settingOf: (key: string) => Json): string {
    let refusal = '';
    Object.keys(body || {}).forEach(function (marker) {
      const m = /^(.+)\.(entries|boxes)$/.exec(marker);
      if (!m) {
        return;
      }
      const setting = settingOf(m[1]);
      const pairs = m[2] === 'entries';
      if (!setting || !(pairs ? SettingEntries.isPairs(setting)
                              : SettingEntries.isBoxes(setting))) {
        return;
      }
      const prefix = m[1] + (pairs ? '.entry.' : '.box.');
      const fields: Map<string, string> = new Map();
      Object.keys(body).forEach(function (name) {
        if (name.indexOf(prefix) === 0) {
          const value = body[name];
          fields.set(name.slice(prefix.length),
            String(Array.isArray(value) ? value[value.length - 1] : value));
          delete body[name];
        }
      });
      const stored = String(body[marker]);
      delete body[marker];
      if (!pairs) {
        body[m[1]] = SettingEntries.foldBoxes(stored,
          Array.from(fields.keys()), setting);
        return;
      }
      const folded = SettingEntries.foldPairs(m[1], fields, setting.entries);
      refusal = refusal || folded.refusal;
      body[m[1]] = folded.text;
    });
    return refusal;
  }

  // THE STORED ORDER IS KEPT: what was held and still is, in its order, then
  // what was ticked now, in the set's.
  private static foldBoxes(stored: string, ticked: string[],
                           setting: Json): string {
    const held = SettingEntries.split(stored, ',').filter(
      function (one, n, all) {
        return ticked.indexOf(one) >= 0 && all.indexOf(one) === n;
      });
    const added = ticked.filter(function (one) {
      return held.indexOf(one) < 0;
    }).sort(function (a, b) {
      return setting.csvValues.indexOf(a) - setting.csvValues.indexOf(b);
    });
    return held.concat(added).join(',');
  }

  private static foldPairs(key: string, fields: Map<string, string>,
                           decl: Json): { text: string; refusal: string } {
    const lines: Map<number, Json> = new Map();
    fields.forEach(function (value, name) {
      const m = /^(\d{1,6})\.(key|value|raw|flag\.(.+))$/.exec(name);
      if (!m) {
        return;
      }
      const line = lines.get(Number(m[1])) || { flags: [] };
      lines.set(Number(m[1]), line);
      if (m[3] !== undefined) {
        line.flags.push(m[3]);
      } else if (m[2] === 'key') {
        line.key = value.trim();
      } else if (m[2] === 'value') {
        line.value = value.trim();
      } else {
        line.raw = value.trim();
      }
    });
    const out: string[] = [];
    let refusal = '';
    Array.from(lines.keys()).sort(function (a, b) {
      return a - b;
    }).forEach(function (number, n) {
      const line = lines.get(number);
      if (line.raw !== undefined) {
        if (line.raw) {
          out.push(line.raw);
        }
        return;
      }
      const first = line.key || '';
      const second = decl.value.kind === 'flags'
        ? SettingEntries.flagsText(line.flags, decl.value.values)
        : line.value || '';
      if (!first && !second) {
        return;
      }
      const problem = SettingEntries.lineProblem(first, second, decl);
      if (problem) {
        refusal = refusal || key + ', entry ' + (n + 1) + ': ' + problem;
        return;
      }
      out.push(second ? first + decl.sign + second : first);
    });
    return { text: out.join(decl.separator), refusal: refusal };
  }

  // The boxes ticked, in the set's order, then any the set does not hold,
  // which the setting's reader is left to refuse.
  private static flagsText(ticked: string[], values: string[]): string {
    return values.filter(function (one) {
      return ticked.indexOf(one) >= 0;
    }).concat(ticked.filter(function (one) {
      return values.indexOf(one) < 0;
    })).join(',');
  }

  // What the setting's text could not carry. Whether a half is RIGHT — a
  // known signal, a class, a jurisdiction — is the setting's check to say.
  private static lineProblem(first: string, second: string,
                             decl: Json): string {
    const holds = function (text: string, sign: string): boolean {
      return sign === ' ' ? /\s/.test(text) : text.indexOf(sign) >= 0;
    };
    const named = decl.separator === ' ' ? 'a space'
      : '"' + decl.separator + '"';
    if (!first) {
      return decl.key.label + ' is empty.';
    }
    if (!second && !decl.value.optional) {
      return decl.value.label + ' is empty.';
    }
    if (holds(first, decl.separator) || holds(second, decl.separator)) {
      return (holds(first, decl.separator) ? decl.key : decl.value).label +
        ' may not contain ' + named +
        ', which separates the entries of this setting.';
    }
    if (holds(first, decl.sign) ||
        (decl.sign !== '=' && holds(second, decl.sign))) {
      return (holds(first, decl.sign) ? decl.key : decl.value).label +
        ' may not contain "' + decl.sign +
        '", which separates the two parts of an entry.';
    }
    return '';
  }

  // -------------------------------------------------------------------------
  // THE BROWSER. Add copies the blank line, so no markup is made here.
  // -------------------------------------------------------------------------
  /**
   * Wires Add and Remove of every list of pairs on the page.
   *
   * @param doc - the document
   * @param t - the page's translator
   * @param changed - called after a line was added or removed, with the form
   * @returns nothing
   */
  static wire(doc: Json, t: Json, changed: (form: Json) => void): void {
    if (!doc || typeof doc.querySelectorAll !== 'function') {
      return;
    }
    const places = doc.querySelectorAll('[data-entries]');
    for (let i = 0; i < (places ? places.length : 0); i++) {
      if (places[i] && typeof places[i].querySelector === 'function') {
        SettingEntries.wireOne(places[i], t, changed);
      }
    }
  }

  // EVERY ATTRIBUTE THAT NAMES THE LINE, not its fields' names alone: a key
  // with a search (#3524) carries the line's number in its ids, its label's
  // `for`, its buttons' values and the address they post to as well.
  /**
   * Gives the blank line the next number.
   *
   * @param blank - the blank line
   * @param from - `.entry.<n>.`
   * @param to - `.entry.<n + 1>.`
   * @returns nothing
   */
  private static renumbered(blank: Json, from: string, to: string): void {
    const all = [blank].concat(Array.prototype.slice.call(
      blank.querySelectorAll('*')));
    all.forEach(function (one: Json) {
      const attributes = one.attributes || [];
      for (let i = attributes.length - 1; i >= 0; i--) {
        const value = String(attributes[i].value);
        if (value.indexOf(from) >= 0) {
          one.setAttribute(attributes[i].name, value.split(from).join(to));
        }
      }
    });
  }

  private static wireOne(place: Json, t: Json,
                         changed: (form: Json) => void): void {
    const list = place.querySelector('ol');
    const add = place.querySelector('[data-entry-add]');
    const none = place.querySelector('[data-entries-none]');
    const blank = place.querySelector('[data-entry-blank]');
    if (!list || !add || !blank) {
      return;
    }
    // The words a line says of itself follow its place; its fields keep the
    // number they were given, which only has to grow.
    const renumber = function (): void {
      const lines = list.querySelectorAll('li:not([data-entry-blank])');
      for (let i = 0; i < lines.length; i++) {
        const n = { n: String(i + 1) };
        lines[i].setAttribute('aria-label',
          t.text('consoleSettings.entries.entry', n));
        lines[i].querySelector('[data-entry-remove]').setAttribute(
          'aria-label', t.text('consoleSettings.entries.removeEntry', n));
      }
      if (none) {
        none.hidden = lines.length > 0;
      }
    };
    add.addEventListener('click', function () {
      const line = blank.cloneNode(true);
      line.removeAttribute('data-entry-blank');
      line.removeAttribute('hidden');
      const off = line.querySelectorAll('[disabled]');
      for (let i = 0; i < off.length; i++) {
        off[i].removeAttribute('disabled');
      }
      const fields = line.querySelectorAll('[name]');
      const number = Number(blank.getAttribute('data-entry')) || 1;
      SettingEntries.renumbered(blank, '.entry.' + number + '.',
                                '.entry.' + (number + 1) + '.');
      blank.setAttribute('data-entry', String(number + 1));
      list.insertBefore(line, blank);
      renumber();
      if (fields.length && fields[0].focus) {
        fields[0].focus();
      }
      changed(add.form);
    });
    list.addEventListener('click', function (event: Json) {
      const button = event && event.target && event.target.closest
        ? event.target.closest('[data-entry-remove]') : null;
      const line = button ? button.closest('li') : null;
      if (!line || line.parentNode !== list) {
        return;
      }
      const next = line.nextElementSibling;
      const after = next && next !== blank ? next
        : line.previousElementSibling;
      const focus = after ? after.querySelector('[data-entry-remove]') : add;
      list.removeChild(line);
      renumber();
      if (focus && focus.focus) {
        focus.focus();
      }
      changed(add.form);
    });
  }
}

export = SettingEntries;
