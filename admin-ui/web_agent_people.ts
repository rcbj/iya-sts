// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_people.ts
//
// ---------------------------------------------------------------------------
// WHO ANSWERS FOR AN AGENT, CHOSEN BY A SEARCH (#3256): the owner, the
// sponsor, the deputy and the operators, on the agent's page and on
// `/admin/agents/new`; and the owners and the operators of an agent host
// (#3271), on its page and on `/admin/agent-hosts/new`. An outside platform's
// sponsor too, and the person a hold is placed on or looked for (#3028).
// Each field has the console's own field search
// (`WebKit.fieldSearchOf()`): Find, five results, Previous and Next.
//
// EACH FIELD OFFERS WHAT THE REGISTER ACCEPTS FOR IT (`common/agents.ts`,
// `namedPerson()` and `takeOperators()`; `agent_hosts_api.ts`,
// `withPrincipals()`), and what is chosen is the entry's distinguished name.
// The register decides: this says only what to offer.
//
// A name can still be typed. One the directory does not have any more is
// shown with a sentence that says so, and it stays until it is replaced.
//
// A static utility class, on `web_kit.ts`'s terms: no state, no log.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');

type Json = any;

interface Field {
  // The name it is posted under.
  name: string;
  kinds: string[];
  many?: boolean;
}

// By the name its search is told apart by. `offer` is the person asked to
// become the sponsor, in a form of its own.
const FIELDS: Record<string, Field> = {
  owner: { name: 'owner', kinds: ['people', 'groups', 'applications'] },
  sponsor: { name: 'sponsor', kinds: ['people'] },
  deputy: { name: 'deputy', kinds: ['people'] },
  operators: { name: 'operators', kinds: ['people', 'groups'], many: true },
  // An agent host's, which has several.
  owners: { name: 'owners', kinds: ['people', 'groups'], many: true },
  offer: { name: 'sponsor', kinds: ['people'] },
  // The person a hold is placed on, and the one the holds are listed for.
  userId: { name: 'userId', kinds: ['people'] },
  person: { name: 'person', kinds: ['people'] }
};

// How a name is shown whose entry is not in the directory
// (`common/agent_party.ts`).
const GONE = /^entryUUID=/i;

/**
 * The fields that name an agent's people.
 */
class AgentPeople {
  /**
   * Whether a search is one of these fields'.
   *
   * @param token - the search's attribute
   * @returns true for one of them
   */
  static accepts(token: string): boolean {
    return Object.prototype.hasOwnProperty.call(FIELDS, token);
  }

  /**
   * Whether a field holds more than one.
   *
   * @param token - the search's attribute
   * @returns true for the operators
   */
  static many(token: string): boolean {
    return AgentPeople.accepts(token) && !!FIELDS[token].many;
  }

  /**
   * What a posted form holds in a field.
   *
   * @param fields - the form's fields
   * @param token - the search's attribute
   * @returns the values, without the empty ones
   */
  static held(fields: Json, token: string): string[] {
    const raw = (fields || {})[FIELDS[token].name];
    return ([] as unknown[]).concat(raw === undefined || raw === null ? []
      : raw).map((one) => String(one).trim()).filter(Boolean);
  }

  /**
   * The page's state after a press: the form as it was with what was chosen,
   * and the results. One search is open at a time.
   *
   * @param before - the state in hand
   * @param fields - the form's fields
   * @param asked - `WebAnswers.fieldSearchOf()`'s answer
   * @param found - the results, or null when a choice closed them
   * @returns the state
   */
  static stateAfter(before: Json, fields: Json, asked: Json,
                    found: Json): Json {
    const token = String(asked.attribute);
    const draft = Object.assign({}, fields);
    if (asked.add) {
      const held = AgentPeople.held(fields, token);
      draft[FIELDS[token].name] = !AgentPeople.many(token) ? asked.add
        : held.some((one) => one.toLowerCase() === asked.add.toLowerCase())
          ? held : held.concat([asked.add]);
    }
    const was = before || {};
    return Object.assign({}, was, {
      error: [],
      draft: draft,
      drafts: Object.assign({}, was.drafts,
        { [String(fields.action || '')]: draft }),
      finds: found ? { [token]: found } : {}
    });
  }

  /**
   * The control of one field: its box or boxes, and its search.
   *
   * @param t - the translator
   * @param token - the search's attribute
   * @param value - what it holds: a text, or a list
   * @param o - `label` (HTML), `post` (where the form posts), `finds` (the
   *   state's results), and optionally `id` and `attrs` of the box and
   *   `gone` (HTML), the sentence about a name that is not there any more,
   *   '' for none
   * @returns the HTML
   */
  static control(t: Json, token: string, value: unknown, o: Json): string {
    const esc = WebKit.esc;
    const field = FIELDS[token];
    const values = ([] as unknown[]).concat(value === undefined ||
      value === null ? [] : value as Json).map(String).filter(Boolean);
    const label = esc(WebKit.unescapeText(WebKit.plainTextOf(o.label)));
    const gone = o.gone === undefined
      ? t.html('consoleAgents.people.gone') : o.gone;
    // Of several boxes the first is the one a required field needs.
    const box = (one: string, id: string, first: boolean): string =>
      '<input type="text" name="' + field.name + '" size="32" ' +
      'maxlength="1024" value="' + esc(one) + '"' +
      (id ? ' id="' + esc(id) + '"' : '') +
      (field.many ? ' aria-label="' + label + '"' : '') +
      (first && o.attrs || '') + '>' + (gone && GONE.test(one)
        ? '<div class="warn fg-warn">' + gone + '</div>' : '');
    return (field.many
      ? values.concat(['']).map((one, i) => box(one, i === values.length
        ? 'fgv-' + token : '', !i)).join(' ')
      : box(values[0] || '', o.id || 'fgv-' + token, true)) +
      WebKit.fieldSearchOf(token, 'principals', (o.finds || {})[token],
        o.post, t, { kinds: field.kinds, many: !!field.many });
  }

  /**
   * One field in a cell of its own, as the console's field grids draw one.
   *
   * @param t - the translator
   * @param token - the search's attribute
   * @param label - the label as HTML
   * @param value - what it holds
   * @param post - where the form posts
   * @param finds - the state's results
   * @param gone - optional; `control()`'s
   * @param attrs - optional; `control()`'s
   * @returns the HTML
   */
  static cell(t: Json, token: string, label: string, value: unknown,
              post: string, finds: Json, gone?: string,
              attrs?: string): string {
    const open = !!(finds || {})[token];
    return '<div id="fgc-' + token + '" class="fg-cell fg-search' +
      (open ? ' fg-search-open' : '') + '" tabindex="-1">' +
      (AgentPeople.many(token) ? '<span class="fg-name">' + label + '</span>'
        : '<label class="fg-name" for="fgv-' + token + '">' + label +
          '</label>') +
      AgentPeople.control(t, token, value, { label: label, post: post,
                                             finds: finds, gone: gone,
                                             attrs: attrs }) +
      '</div>';
  }

  /**
   * The first button of a form with searches: Enter in a box presses it, and
   * not a Find or a Use.
   *
   * @param label - the form's own button, as HTML
   * @returns the HTML
   */
  static defaultButton(label: string): string {
    return '<button type="submit" class="default-submit" tabindex="-1" ' +
      'aria-hidden="true" formnovalidate>' + label + '</button>';
  }

  /**
   * The words of a field on the create page (`WebKit.createForm()`).
   *
   * @param t - the translator
   * @param token - the search's attribute
   * @param label - the label as HTML
   * @param post - where the form posts
   * @param finds - the state's results
   * @param gone - optional; `control()`'s
   * @returns the row
   */
  static words(t: Json, token: string, label: string, post: string,
               finds: Json, gone?: string): Json {
    return { label: label, type: 'drawn', search: token,
             many: AgentPeople.many(token),
             searching: !!(finds || {})[token],
             draw: (id: string, value: unknown, attrs: string): string =>
               AgentPeople.control(t, token, value, { label: label,
                 post: post, finds: finds, id: id, attrs: attrs,
                 gone: gone }) };
  }
}

export = AgentPeople;
