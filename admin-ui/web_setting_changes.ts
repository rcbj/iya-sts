// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: web_setting_changes.ts
//
// ---------------------------------------------------------------------------
// WHAT WAS CHANGED IN THE SETTINGS ON A PAGE (#3256).
//
// A settings form holds a whole group, and its Save used to send every row:
// each became a runtime override, changed or not, and a row another
// administrator had changed since was written back to what this page still
// showed. The Save now sends the settings that were changed and no other. A
// rule between two settings loses nothing by it: the server judges a posted
// value against the posted one of the other setting, or against what that
// setting is now.
//
// The rows changed and not saved are also kept when the page is drawn again:
// after a refused save, or after a Save of another tab, whose answer draws
// the whole page. They are marked, and so is the tab that holds them.
//
// Only a form whose rows carry `data-setting` (`SettingsForms.row()`) is
// looked at. A static utility class; it runs in a browser, so it logs
// nothing.
// ---------------------------------------------------------------------------

type Json = any;
type Fields = Map<string, string>;

/**
 * Compares the settings forms of a page with what they were drawn with.
 */
class SettingChanges {
  // What each form held when it was drawn, by setting.
  private static drawn: WeakMap<object, Fields> = new WeakMap();

  // The forms of settings on the page, and nothing where the document is a
  // stand-in with no selectors.
  private static forms(doc: Json): Json[] {
    const out: Json[] = [];
    if (!doc || typeof doc.querySelectorAll !== 'function') {
      return out;
    }
    const rows = doc.querySelectorAll('tr[data-setting]');
    for (let i = 0; i < (rows ? rows.length : 0); i++) {
      const form = rows[i] && typeof rows[i].closest === 'function'
        ? rows[i].closest('form') : null;
      if (form && out.indexOf(form) < 0) {
        out.push(form);
      }
    }
    return out;
  }

  private static rowsOf(form: Json): Json[] {
    return Array.prototype.slice.call(
      form.querySelectorAll('tr[data-setting]'));
  }

  /**
   * Which setting a field belongs to: the field of its name, or one of those
   * a list is drawn with, whose marker field is in the same form.
   *
   * @param name - the field's name
   * @param names - every name in the form
   * @returns the setting's key
   */
  static keyOf(name: string, names: string[]): string {
    const m = /^(.+?)\.(ordered|entries|boxes)$/.exec(name) ||
      /^(.+?)\.(pick|rank|entry|box)\..+$/.exec(name);
    const marker = m && ({ pick: 'ordered', rank: 'ordered',
      entry: 'entries', box: 'boxes' }[m[2]] || m[2]);
    return m && names.indexOf(m[1] + '.' + marker) >= 0 ? m[1] : name;
  }

  /**
   * A form's fields as one comparable text per setting.
   *
   * @param data - the form's FormData
   * @returns the texts by key
   */
  static textsOf(data: Json): Fields {
    const pairs: [string, string][] = [];
    data.forEach(function (value: Json, name: string) {
      pairs.push([String(name), String(value)]);
    });
    const names = pairs.map(function (one) { return one[0]; });
    const lists: Map<string, string[]> = new Map();
    pairs.forEach(function (one) {
      const key = SettingChanges.keyOf(one[0], names);
      const list = lists.get(key) || [];
      lists.set(key, list);
      // A line added and left blank is no change.
      if (one[1] !== '' || one[0] === key) {
        list.push(JSON.stringify(one));
      }
    });
    const out: Fields = new Map();
    lists.forEach(function (list, key) {
      out.set(key, list.sort().join('\n'));
    });
    return out;
  }

  /**
   * Notes what every settings form holds, as it is drawn.
   *
   * @param doc - the document
   * @param dataOf - a form's FormData
   * @returns nothing
   */
  static note(doc: Json, dataOf: (form: Json) => Json): void {
    SettingChanges.forms(doc).forEach(function (form) {
      SettingChanges.drawn.set(form, SettingChanges.textsOf(dataOf(form)));
    });
  }

  /**
   * The settings of a form that no longer hold what they were drawn with.
   *
   * @param form - the form
   * @param data - its FormData
   * @returns the keys, or null for a form that was not noted
   */
  static changed(form: Json, data: Json): string[] | null {
    const before = form ? SettingChanges.drawn.get(form) : null;
    if (!before) {
      return null;
    }
    const now = SettingChanges.textsOf(data);
    return SettingChanges.rowsOf(form).map(function (row) {
      return String(row.getAttribute('data-setting'));
    }).filter(function (key) {
      return now.has(key) && now.get(key) !== before.get(key);
    });
  }

  /**
   * Takes the settings that were not changed out of the fields to send.
   *
   * @param form - the form
   * @param fields - its fields, changed in place
   * @param changed - the keys that were changed
   * @returns nothing
   */
  static drop(form: Json, fields: Json, changed: string[]): void {
    const own = SettingChanges.rowsOf(form).map(function (row) {
      return String(row.getAttribute('data-setting'));
    });
    const names = Object.keys(fields);
    names.forEach(function (name) {
      const key = SettingChanges.keyOf(name, names);
      if (own.indexOf(key) >= 0 && changed.indexOf(key) < 0) {
        delete fields[name];
      }
    });
  }

  /**
   * Copies the rows that were changed and not saved, before the page is
   * drawn again.
   *
   * @param doc - the document, as it still is
   * @param dataOf - a form's FormData
   * @param settled - the keys just saved or reset, which are not kept
   * @returns the rows by key
   */
  static keep(doc: Json, dataOf: (form: Json) => Json,
              settled: string[]): Map<string, Json> {
    const out: Map<string, Json> = new Map();
    SettingChanges.forms(doc).forEach(function (form) {
      const keys = SettingChanges.changed(form, dataOf(form)) || [];
      SettingChanges.rowsOf(form).forEach(function (row) {
        const key = String(row.getAttribute('data-setting'));
        if (keys.indexOf(key) >= 0 && settled.indexOf(key) < 0) {
          out.set(key, SettingChanges.copyOf(row));
        }
      });
    });
    return out;
  }

  // A copy has none of the row's listeners, so the page's own wiring runs on
  // it as on a row just drawn. A drop-down's choice is not copied with it.
  private static copyOf(row: Json): Json {
    const copy = row.cloneNode(true);
    const from = row.querySelectorAll('input,select,textarea');
    const to = copy.querySelectorAll('input,select,textarea');
    for (let i = 0; i < from.length; i++) {
      to[i].value = from[i].value;
      if (from[i].type === 'checkbox') {
        to[i].checked = from[i].checked;
      }
    }
    return copy;
  }

  /**
   * Puts the rows kept back into the page just drawn, before it is wired.
   *
   * @param doc - the document, drawn again
   * @param kept - the rows by key
   * @returns whether any was put back
   */
  static restore(doc: Json, kept: Map<string, Json>): boolean {
    let any = false;
    SettingChanges.forms(doc).forEach(function (form) {
      SettingChanges.rowsOf(form).forEach(function (row) {
        const old = kept.get(String(row.getAttribute('data-setting')));
        if (!old || !row.parentNode) {
          return;
        }
        any = true;
        // The editors of certificate sign-in draw themselves from their box.
        const box = row.querySelector('[data-structured]')
          ? row.querySelector('textarea') : null;
        const typed = box ? old.querySelector('textarea') : null;
        if (box && typed) {
          box.value = typed.value;
          return;
        }
        // The value's cell alone: what the row says of its source, and its
        // Reset, are the server's answer and may be new.
        const place = row.children[1];
        const cell = old.children[1];
        if (place && cell) {
          row.replaceChild(cell, place);
        }
      });
    });
    return any;
  }

  /**
   * Marks the rows changed and not saved, and the tabs that hold one.
   *
   * @param doc - the document
   * @param dataOf - a form's FormData
   * @param words - the mark's text, in the reader's language
   * @returns nothing
   */
  static mark(doc: Json, dataOf: (form: Json) => Json, words: string): void {
    const forms = SettingChanges.forms(doc);
    forms.forEach(function (form) {
      const keys = SettingChanges.changed(form, dataOf(form)) || [];
      SettingChanges.rowsOf(form).forEach(function (row) {
        SettingChanges.say(doc, row, row.children[0],
          keys.indexOf(String(row.getAttribute('data-setting'))) >= 0, words);
      });
    });
    if (!forms.length) {
      return;
    }
    const links = doc.querySelectorAll('.tabbar a[href^="#"]');
    for (let i = 0; i < links.length; i++) {
      const panel = doc.getElementById(
        String(links[i].getAttribute('href')).slice(1));
      SettingChanges.say(doc, links[i], links[i],
        !!(panel && panel.querySelector('tr.cfg-unsaved')), words);
    }
  }

  private static say(doc: Json, marked: Json, place: Json, on: boolean,
                     words: string): void {
    if (!place || marked.classList.contains('cfg-unsaved') === on) {
      return;
    }
    marked.classList.toggle('cfg-unsaved', on);
    if (on) {
      const note = doc.createElement('span');
      note.className = 'cfg-unsaved-note';
      note.textContent = ' ' + words;
      place.appendChild(note);
      return;
    }
    const note = place.querySelector('.cfg-unsaved-note');
    if (note) {
      note.parentNode.removeChild(note);
    }
  }
}

export = SettingChanges;
