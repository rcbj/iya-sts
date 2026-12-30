// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_people.ts
//
// ---------------------------------------------------------------------------
// WHAT AN AGENT PAGE NAMES, CHOSEN BY A SEARCH (#3256, #3028). First the people
// who answer for an agent: the owner, the
// sponsor, the deputy and the operators, on the agent's page and on
// `/admin/agents/new`; and the owners and the operators of an agent host
// (#3271), on its page and on `/admin/agent-hosts/new`. An outside platform's
// sponsor too, and the person a hold is placed on or looked for (#3028).
//
// AND EVERY OTHER FIELD THERE THAT NAMES SOMETHING THIS REALM HAS: an agent, a
// delegation, a platform, a host, a client, a role, a SPIFFE ID, a policy, an
// operation. `FIELDS` is the whole list and `web_agent_finds.ts` says where
// each kind is found; `tests/agent_console_fields.js` fails on a text box of
// these pages that is neither here nor named there with its reason.
//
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
import AgentFinds = require('./web_agent_finds');
import WebKit = require('./web_kit');
import XacmlFields = require('./web_xacml_fields');

type Json = any;

interface Field {
  // The name it is posted under.
  name: string;
  // People, groups and applications, by their entry; or one other kind.
  kinds?: string[];
  kind?: string;
  many?: boolean;
  // Whether a value this realm does not have is as good, which is said.
  typed?: boolean;
  // Which of a page's forms it is in, where two post the same action.
  form?: string;
  max?: number;
  // One box of values with a comma between them.
  list?: boolean;
  // Whether the name of what it holds is shown beside it, and what is chosen
  // where that is not the entry's name (`web_xacml_fields.ts`).
  named?: boolean;
  by?: string;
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
  // An agent host's own Agent Supervisors (#3523), in a form of their own:
  // under two-person approval a change to them is held, and a change to the
  // owners is not.
  supervisors: { name: 'supervisors', kinds: ['people', 'groups'],
                 many: true, form: 'supervisors' },
  offer: { name: 'sponsor', kinds: ['people'] },
  // The person a hold is placed on, and the one the holds are listed for.
  userId: { name: 'userId', kinds: ['people'] },
  person: { name: 'person', kinds: ['people'] },
  agent: { name: 'agent', kind: 'agents' },
  delegation: { name: 'delegation', kind: 'delegations' },
  platform: { name: 'platform', kind: 'platforms' },
  host: { name: 'host', kind: 'hosts' },
  // Where a hold is placed.
  hostId: { name: 'hostId', kind: 'hosts' },
  // An agent host's own: the application it runs, by its identifier (#3521).
  // `clientId` is what the page of an agent with no host names it by.
  application: { name: 'application', kind: 'applications',
                 form: 'settings', max: 256 },
  clientId: { name: 'clientId', kind: 'applications', form: 'settings',
              max: 256 },
  spiffeIds: { name: 'spiffeIds', kind: 'spiffe', many: true, typed: true,
               form: 'settings', max: 256 },
  roles: { name: 'roles', kind: 'roles', many: true, form: 'settings',
           max: 256 },
  // An outside platform's.
  audiences: { name: 'audiences', kind: 'applications', many: true,
               typed: true },
  operations: { name: 'operations', kind: 'operations', many: true,
                typed: true },
  // One schema's operation, posted as `operation`. `*` can be typed: the
  // register does not list it, and with no schema it makes every
  // consequential operation require a reason.
  schemaOperation: { name: 'operation', kind: 'operations', typed: true,
                     form: 'registerSchema', max: 128 },
  federation: { name: 'federation', kind: 'federations' },
  // An agent's limits.
  forbiddenOperations: { name: 'forbiddenOperations', kind: 'operations',
                         many: true, typed: true, form: 'limits' },
  forbiddenResources: { name: 'forbiddenResources', kind: 'applications',
                        many: true, typed: true, form: 'limits' },
  operationClasses: { name: 'operationClasses', kind: 'classes', many: true,
                      typed: true, form: 'limits' },
  policy: { name: 'policy', kind: 'policies', max: 64 },
  // An agent's credential: what its kind says it is, and on a rotation, whose
  // kind is known, a client or a SPIFFE ID. The issuer is a workload's.
  ref: { name: 'ref', kind: 'references', typed: true },
  client: { name: 'ref', kind: 'applications' },
  spiffe: { name: 'ref', kind: 'spiffe', typed: true },
  issuer: { name: 'issuer', kind: 'issuers', typed: true }
};
// And those of Protocols → XACML, each by a name no field here has.
Object.assign(FIELDS, XacmlFields.FIELDS);

// What the reference of a credential being issued is, by its kind. The other
// kinds have no list: a certificate's is its thumbprint.
const REFERENCES: Record<string, string> = { 'oauth-client': 'applications',
                                             spiffe: 'spiffe' };

// A page with several forms of one field tells them apart by what follows
// the first full stop of the token.
const base = (token: string): string => String(token).split('.')[0];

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
    return Object.prototype.hasOwnProperty.call(FIELDS, base(token));
  }

  /**
   * Whether a field holds more than one.
   *
   * @param token - the search's attribute
   * @returns true for the operators
   */
  static many(token: string): boolean {
    return AgentPeople.accepts(token) && !!(FIELDS[base(token)].many ||
                                            FIELDS[base(token)].list);
  }

  /**
   * The kind a field is searched for as.
   *
   * @param token - the search's attribute
   * @param fields - the form's fields: a reference is what its kind says
   * @returns `principals`, a kind of `web_agent_finds.ts`, or one it does not
   *   have, which finds nothing
   */
  static kindOf(token: string, fields: Json): string {
    const kind = FIELDS[base(token)].kind || 'principals';
    return kind === 'references'
      ? REFERENCES[String((fields || {}).kind || '')] || kind : kind;
  }

  /**
   * Under what a page keeps the draft of the form a search is in.
   *
   * @param action - the form's action
   * @param token - the search's attribute
   * @returns the key in `state.drafts`
   */
  static draftKey(action: string, token: string): string {
    if (XacmlFields.accepts(token)) {
      return XacmlFields.draftKey(action, token);
    }
    const form = FIELDS[base(token)].form;
    const own = String(token).slice(base(token).length);
    return action + (action && form ? ':' + form : '') + own;
  }

  /**
   * What the form of a field held when a search in it was pressed.
   *
   * @param state - the page's state
   * @param action - the form's action, '' for a filter
   * @param token - the search's attribute, one of the form's
   * @returns the fields, or null where there was none
   */
  static draftOf(state: Json, action: string, token: string): Json {
    return ((state || {}).drafts || {})[AgentPeople.draftKey(action, token)] ||
      null;
  }

  /**
   * The name a field is posted under.
   *
   * @param token - the search's attribute
   * @returns the name
   */
  static nameOf(token: string): string {
    return FIELDS[base(token)].name || XacmlFields.entryNameOf(token) ||
      XacmlFields.parameterOf(token);
  }

  /**
   * What a posted form holds in a field.
   *
   * @param fields - the form's fields
   * @param token - the search's attribute
   * @returns the values, without the empty ones
   */
  static held(fields: Json, token: string): string[] {
    const raw = (fields || {})[AgentPeople.nameOf(token)];
    if (FIELDS[base(token)].list) {
      return XacmlFields.listed(raw);
    }
    return ([] as unknown[]).concat(raw === undefined || raw === null ? []
      : raw).map((one) => String(one).trim()).filter(Boolean);
  }

  /**
   * What a field holds once something was chosen for it.
   *
   * @param token - the search's attribute
   * @param fields - the form's fields
   * @param chosen - what was chosen
   * @returns the one value, the list, or the list in one text
   */
  static withChosen(token: string, fields: Json,
                    chosen: string): string | string[] {
    if (!AgentPeople.many(token)) {
      return chosen;
    }
    const held = AgentPeople.held(fields, token);
    const all = held.some((one) =>
      one.toLowerCase() === chosen.toLowerCase())
      ? held : held.concat([chosen]);
    return FIELDS[base(token)].list ? all.join(', ') : all;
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
      draft[AgentPeople.nameOf(token)] = AgentPeople.withChosen(token, fields,
                                                                asked.add);
    }
    const was = before || {};
    return Object.assign({}, was, {
      error: [],
      draft: draft,
      drafts: Object.assign({}, was.drafts,
        { [AgentPeople.draftKey(String(fields.action || ''), token)]:
          draft }),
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
    const field = FIELDS[base(token)];
    const kind = field.kind || 'principals';
    const found = (o.finds || {})[token];
    const values = ([] as unknown[]).concat(value === undefined ||
      value === null ? [] : value as Json).map(String).filter(Boolean);
    const label = esc(WebKit.unescapeText(WebKit.plainTextOf(o.label)));
    const gone = o.gone === undefined
      ? t.html('consoleAgents.people.gone') : o.gone;
    // AN ID IS SHOWN WITH ITS NAME, which the runtime puts in the line after
    // the box (`nameField()`), whichever way the value got there.
    const named = !field.list && (kind === 'references' || !!field.named ||
                                  AgentFinds.named(kind));
    // Of several boxes the first is the one a required field needs.
    const box = (one: string, id: string, first: boolean): string =>
      '<input type="text" name="' + WebKit.esc(AgentPeople.nameOf(token)) +
      '" size="32" ' +
      'maxlength="' + String(field.max || 1024) + '" value="' + esc(one) +
      '"' +
      (id ? ' id="' + esc(id) + '"' : '') +
      (field.many ? ' aria-label="' + label + '"' : '') +
      (named ? ' data-named="' + esc(token) + '"' : '') +
      (first && o.attrs || '') + '>' + (named
        ? '<span class="fg-named" dir="auto" aria-live="polite"></span>'
        : '') + (gone && GONE.test(one)
        ? '<div class="warn fg-warn">' + gone + '</div>' : '');
    return (field.many
      // One empty box more, and two in a list that may be emptied: the
      // runtime sends nothing for one empty box alone.
      ? values.concat(field.kind ? ['', ''] : ['']).map((one, i) =>
        box(one, i === values.length ? 'fgv-' + token : '', !i)).join(' ')
      : box(values[0] || '', o.id || 'fgv-' + token, true)) +
      AgentPeople.search(t, token, found, o.post,
                         WebKit.plainTextOf(o.label)) +
      (field.typed ? '<span class="state-none fg-hint">' +
        t.html('consoleKit.find.typed') + '</span>' : '');
  }

  /**
   * The search of one field.
   *
   * @param t - the translator
   * @param token - the search's attribute
   * @param found - its results, or nothing
   * @param post - where the form posts
   * @param called - the field's name, as text
   * @returns the HTML
   */
  static search(t: Json, token: string, found: Json, post: string,
                called: string): string {
    const field = FIELDS[base(token)];
    const kind = field.kind || 'principals';
    // A reference is searched for as its kind says, which only the results
    // know: until then it is either.
    const of = AgentFinds.of(found ? found.kind : kind);
    return WebKit.fieldSearchOf(token, kind, found, post, t,
      { kinds: field.kinds, many: AgentPeople.many(token),
        called: XacmlFields.accepts(token) ? called : '',
        handles: !!field.by,
        word: field.kind ? (kind === 'references' ? kind
          : (of as Json).word) : '',
        noun: of ? of.noun : 'application' });
  }

  /**
   * One field of a page that is not drawn again for a search: the runtime
   * draws the results in the cell (`ConsoleRuntime.searchInPlace()`), and
   * everything else that was typed on the page stays.
   *
   * @param t - the translator
   * @param token - the search's attribute, one of `XacmlFields`
   * @param label - the label as HTML
   * @param value - what it holds
   * @param post - where the form posts
   * @param o - optional: `id` and `attrs` of the box, `bare` where the page
   *   has the label already, and `issuer`, whose subject an event names
   * @returns the HTML
   */
  static live(t: Json, token: string, label: string, value: unknown,
              post: string, o: Json = {}): string {
    const esc = WebKit.esc;
    const id = String(o.id || 'fgv-' + token);
    return '<div id="fgc-' + esc(token) + '" class="fg-cell fg-search ' +
      'fg-solo fg-live" tabindex="-1" data-called="' +
      esc(WebKit.unescapeText(WebKit.plainTextOf(label))) + '"' +
      (o.issuer ? ' data-issuer="' + esc(o.issuer) + '"' : '') + '>' +
      (o.bare ? '' : '<label class="fg-name" for="' + esc(id) + '">' + label +
        '</label>') +
      AgentPeople.control(t, token, value, { label: label, post: post,
        finds: {}, id: id, attrs: o.attrs }) + '</div>';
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
    return '<div id="fgc-' + WebKit.esc(token) + '" class="fg-cell fg-search' +
      (XacmlFields.accepts(token) ? ' fg-solo' : '') +
      (open ? ' fg-search-open' : '') + '" tabindex="-1">' +
      (FIELDS[base(token)].many ? '<span class="fg-name">' + label + '</span>'
        : '<label class="fg-name" for="fgv-' + WebKit.esc(token) + '">' +
          label +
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
