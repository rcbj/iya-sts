// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_answers.ts
//
// ---------------------------------------------------------------------------
// WHAT A FORM'S ANSWER DRAWS, WHERE A NOTICE IS NOT ENOUGH (#446, 2026-10-05).
//
// Most of the console's forms are one act whose answer is a sentence: the
// runtime sends the form to its operation and draws the page again with that
// sentence in the strip, which is what `respondToAction()`'s 303 did. The
// server-rendered console answered three other kinds of form with a PAGE, in
// the handlers the cutover deleted, and each of them is here, drawn from the
// operation's answer and nothing else:
//
//   1. **A SECRET SHOWN ONCE.** A generated password, a reset or activation
//      link, an app password, a realm's bootstrap password, a keytab, an EAB
//      key, a SCEP challenge, a private key (a DID key, an RFC 8705 client
//      certificate, a person's assertion key, a remote PEP's listener). A
//      redirect would carry it on a query string — the browser history, the
//      access log, the next request's `Referer` — so each was a 200 page,
//      `no-store`, and here it is drawn in place: never on a URL, never in
//      the history, gone when the reader moves on. `once()`.
//   2. **A ROUND TRIP THAT WRITES NOTHING.** A field grid's "+" and bin, the
//      new-user and new-application forms' view switch: the form posted to
//      itself and came back with one box more or fewer and every other box
//      as it was. Each of those forms' hidden `action` is the write (`create`,
//      `update-fields`), so sent to the operation such a press would MAKE
//      something; here it is drawn again from what the form holds, and
//      nothing is sent. `roundTrip()`.
//   3. **A REDRAW FROM AN ANSWER.** A refused create or edit comes back to
//      its form with every box as it was and the reasons above it, rather
//      than to an empty form with a sentence; Fill, Generate secret and a
//      loaded RFC 9728 document put what they answered into the form; the
//      PKI workbench's buttons answer the workbench's next draft; an OpenID
//      Federation resolution is shown under the form that asked. `redraw()`.
//
// The renderers these pages are drawn by already took the state (`state`,
// `prefill`), because the server drew the same pages through them; this file
// builds that state from the form and the answer, which is what the deleted
// handlers did on the server.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import WebMask = require('../common/web_mask');
import XacmlFields = require('./web_xacml_fields');

type Json = any;

// THE FORMS WHOSE BUTTONS ROUND-TRIP. The submitter's name is the press:
// `grow` and `drop` are the field grid's "+" and bin, `switchview` the
// simple / advanced switch. Every other submitter on these forms is the act.
const ROUND_TRIP_PAGES = ['/admin/users/new', '/admin/users/edit',
                          '/admin/applications/new',
                          '/admin/applications/edit',
                          '/admin/users/service-account'];
const ROUND_TRIP_NAMES = ['grow', 'drop', 'switchview'];

// A PERSON'S SERVICE ACCOUNT FORM (#600) posts to a route of its own, so that
// its Remove, Find, Previous, Next and Add are told apart from every other
// form on the person's page; its Save resolves through the users action's
// `mirrors` to `set-service-account`.
const SERVICE_ACCOUNT_PAGE = '/admin/users/service-account';

// A GROUP'S OWNERS TAB (#603) posts to a route of its own for the same
// reason: its Find, Previous and Next are told apart from the group page's
// other forms, and its Add and Remove resolve through the groups action's
// `mirrors` to `add-owner` and `remove-owner`.
const GROUP_OWNERS_PAGE = '/admin/groups/owners';

// A ROLE'S OWNERS TAB (#604), the group's arrangement on a role.
const ROLE_OWNERS_PAGE = '/admin/roles/owners';

// A DIRECTORY OBJECT'S CREATE PAGE (#1132) posts to itself, so a refused
// create comes back to the page with every box as it was typed and the
// reasons floating over the form (`WebKit.createForm()`), and a create that
// succeeds lands on what it made (`landing()`).
const CREATE_PAGES = ['/admin/groups/new', '/admin/roles/new',
                      '/admin/devices/new', '/admin/attribute-sources/new',
                      '/admin/secret-destinations/new',
                      '/admin/agents/new', '/admin/agent-hosts/new'];

// AN AGENT'S OWNER, SPONSOR, DEPUTY AND OPERATORS (#3256), and an agent
// host's owners and operators (#3271), are searched for on its page and on
// its create page, and the person of a hold (#3028) on the page of holds.
// A search is told apart from an act by `fgsearch` and `fgadd` alone, which no other form there carries.
const AGENT_PAGES = ['/admin/agents', '/admin/agents/new',
                     '/admin/agent-hosts', '/admin/agent-hosts/new',
                     '/admin/agent-platforms', '/admin/agent-holds',
                     '/admin/agent-delegations'];

// AN APPLICATION'S OWNERS TAB (#604), the same arrangement.
const APPLICATION_OWNERS_PAGE = '/admin/applications/owners';

// MONITORING → NODE HEALTH (#611): its Collect buttons' answer is drawn on
// the page rather than as a notice.
const NODE_HEALTH_PAGE = '/admin/node-health';
// DIRECTORY → POLICIES (#609): a named passkey profile's form searches the
// realm's applications for its applications box. Its forms post to the page
// itself, and a press is told apart from their Save by `fgsearch` and
// `fgadd` alone — neither is a field any policy form carries.
const POLICIES_PAGE = '/admin/policies';
// A REMOTE PEP'S ROUTE FORMS (#1760): Create a New Route and the route's own
// page both post to `/admin/xacml/peps`, and their Application chooser's
// Find, Previous, Next, Use and Clear are told apart from the save by
// `fgsearch` and `fgadd` alone, which no other form posting there carries.
const PEP_ROUTES_PAGE = '/admin/xacml/peps';
// The reason `common/ownership.ts` gives for an administrator's mark (#607),
// to the letter: the in-place redraw after the Owners tab's checkbox adds or
// takes it off the reasons the page holds.
const OWNER_MARK_REASON = 'an administrator closed it to its owners';

/**
 * Draws the answers a notice cannot carry.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class WebAnswers {
  /**
   * Whether a form field was posted.
   *
   * @param fields - the form's fields
   * @param name - the field
   * @returns true when it is present
   */
  static has(fields: Json, name: string): boolean {
    return !!fields && fields[name] !== undefined;
  }

  /**
   * One value of a form field, the last where it was posted more than once.
   *
   * @param fields - the form's fields
   * @param name - the field
   * @returns the value, or an empty string
   */
  static one(fields: Json, name: string): string {
    const value = fields ? fields[name] : undefined;
    if (Array.isArray(value)) {
      return String(value.length ? value[value.length - 1] : '');
    }
    return value === undefined || value === null ? '' : String(value);
  }

  /**
   * The route a person's service account form posts to (#600).
   */
  static readonly SERVICE_ACCOUNT_PAGE = SERVICE_ACCOUNT_PAGE;
  static readonly GROUP_OWNERS_PAGE = GROUP_OWNERS_PAGE;
  static readonly ROLE_OWNERS_PAGE = ROLE_OWNERS_PAGE;
  static readonly APPLICATION_OWNERS_PAGE = APPLICATION_OWNERS_PAGE;
  static readonly POLICIES_PAGE = POLICIES_PAGE;
  static readonly PEP_ROUTES_PAGE = PEP_ROUTES_PAGE;

  /**
   * Every non-empty value of a form field, in the order posted.
   *
   * @param fields - the form's fields
   * @param name - the field
   * @returns the values
   */
  static all(fields: Json, name: string): string[] {
    const value = fields ? fields[name] : undefined;
    return (value === undefined || value === null ? [] : [].concat(value))
      .map(function (one) {
        return String(one == null ? '' : one).trim();
      }).filter(function (one) {
        return !!one;
      });
  }

  // THE SERVICE ACCOUNT FORM AS IT STANDS (#600): the owners in its table
  // (one hidden `owner` per row, in order), what each was called when the
  // search offered it, and the destination and secret name as typed — so a
  // Remove or a search draws the form again with nothing lost.
  /**
   * The service account form's draft, read from the form.
   *
   * @param fields - the form's fields
   * @param before - the draft drawn last, whose labels are kept
   * @returns `{ owners, labels, destination, secretName, find }`
   */
  static serviceAccountDraftOf(fields: Json, before?: Json): Json {
    const labels = Object.assign({}, (before && before.labels) || {});
    // A press in one of the tab's forms keeps what the OTHER form showed:
    // its search results, and a field it alone holds (#602).
    const kept = function (name) {
      return WebAnswers.has(fields, name) ? WebAnswers.one(fields, name)
        : String((before && before[name]) || '');
    };
    return {
      owners: WebAnswers.all(fields, 'owner'),
      labels: labels,
      destination: kept('destination'),
      destinationLabel: String((before && before.destinationLabel) || ''),
      secretName: kept('secretName'),
      find: (before && before.find) || null,
      destFind: (before && before.destFind) || null
    };
  }

  /**
   * A draft with its push destination set to one the search offered (#602),
   * named as the search named it.
   *
   * @param draft - `serviceAccountDraftOf()`'s answer
   * @param id - the destination's DN
   * @returns the draft
   */
  static withDestinationUsed(draft: Json, id: string): Json {
    const offered = ((draft.destFind && draft.destFind.rows) || [])
      .filter(function (one) {
        return one.value === id;
      })[0];
    return Object.assign({}, draft, {
      destination: String(id || ''),
      destinationLabel: offered ? offered.label : ''
    });
  }

  /**
   * A draft with one more owner, kept once; its label taken from the search
   * that offered it.
   *
   * @param draft - `serviceAccountDraftOf()`'s answer
   * @param dn - the owner's DN
   * @returns the draft
   */
  static withOwnerAdded(draft: Json, dn: string): Json {
    const out = Object.assign({}, draft, {
      owners: (draft.owners || []).slice(),
      labels: Object.assign({}, draft.labels || {})
    });
    const comparable = function (one) {
      return String(one || '').toLowerCase().replace(/\s*,\s*/g, ',');
    };
    const value = String(dn || '').trim();
    if (!value || out.owners.some(function (one) {
      return comparable(one) === comparable(value);
    })) {
      return out;
    }
    out.owners.push(value);
    const offered = ((draft.find && draft.find.rows) || [])
      .filter(function (one) {
        return comparable(one.value) === comparable(value);
      })[0];
    if (offered) {
      out.labels[value] = { kind: offered.kind, label: offered.label };
    }
    return out;
  }

  /**
   * The values of a form field as a list.
   *
   * @param fields - the form's fields
   * @param name - the field
   * @returns the values
   */
  static many(fields: Json, name: string): string[] {
    const value = fields ? fields[name] : undefined;
    if (value === undefined || value === null) {
      return [];
    }
    return [].concat(value).map(String).filter(function (one) {
      return one !== '';
    });
  }

  // The protocol families a create form ticked, through the page's own
  // choices: a combined choice (`vc`) stands for the families it names, as
  // `applications.familiesOfChoices()` reads it on the server.
  /**
   * The protocol families a new-application form ticked.
   *
   * @param fields - the form's fields
   * @param json - the page's answer, with its `familyChoices`
   * @returns the families
   */
  static familiesOf(fields: Json, json: Json): string[] {
    const out = [];
    const choices = (json && json.familyChoices) || [];
    WebAnswers.many(fields, 'protocol')
      .concat(WebAnswers.many(fields, 'protocols'))
      .forEach(function (value) {
        const id = value.trim().toLowerCase();
        const row = choices.filter(function (one) {
          return one.id === id;
        })[0];
        const families = row && row.families && row.families.length
          ? row.families : [id];
        families.forEach(function (one) {
          if (one && out.indexOf(one) < 0) {
            out.push(one);
          }
        });
      });
    return out;
  }

  /**
   * A copy of an answer, so a redraw never edits the one in hand.
   *
   * @param json - the answer
   * @returns its copy
   */
  static copy(json: Json): Json {
    return JSON.parse(JSON.stringify(json || {}));
  }

  // A new-user form's values, put back: the boxes from the posted draft,
  // the username, the credential and the view. `newUserBody()` reads them
  // from `prefill`, and `username` and `credential` from the answer itself,
  // as `newUserJson(req, prefill)` put them there.
  /**
   * The new-user page's answer with what its form held put back.
   *
   * @param json - the page's answer
   * @param fields - the form's fields
   * @param view - the view to draw, `simple` or `advanced`
   * @returns the answer to draw
   */
  static newUserAgain(json: Json, fields: Json, view: string): Json {
    const out = WebAnswers.copy(json);
    out.username = WebAnswers.one(fields, 'username');
    out.credential = WebAnswers.one(fields, 'credential') ||
                     out.credential;
    out.prefill = { username: out.username, credential: out.credential,
                    fields: {}, view: view, draft: fields };
    return out;
  }

  // ---------------------------------------------------------------------------
  // 2. THE ROUND TRIPS
  // ---------------------------------------------------------------------------
  /**
   * Whether a press is a round trip that writes nothing.
   *
   * @param page - the console path the form posts to
   * @param fields - the form's fields, the submitter's among them
   * @returns true for "+", a bin and a view switch on the four field grids
   */
  static isRoundTrip(page: string, fields: Json): boolean {
    if (ROUND_TRIP_PAGES.indexOf(page) < 0) {
      return false;
    }
    return ROUND_TRIP_NAMES.some(function (name) {
      return WebAnswers.has(fields, name);
    });
  }

  /**
   * The page's answer drawn again after a round trip.
   *
   * @param page - the console path the form posts to
   * @param fields - the form's fields
   * @param json - the answer of the page in hand
   * @returns the answer to draw
   */
  static roundTrip(page: string, fields: Json, json: Json): Json {
    const switched = WebAnswers.has(fields, 'switchview')
      ? WebAnswers.one(fields, 'switchview') : WebAnswers.one(fields, 'view');
    if (page === '/admin/users/new') {
      return WebAnswers.newUserAgain(json, fields, switched);
    }
    const out = WebAnswers.copy(json);
    // A REMOVE IN THE SERVICE ACCOUNT FORM (#600): the row's owner taken out
    // of the table, everything else as it was. The draft has a member of its
    // own, so the person's Attributes grid, which draws from `state.draft`,
    // is left alone.
    if (page === SERVICE_ACCOUNT_PAGE) {
      const before = out.state || {};
      const draft = WebAnswers.serviceAccountDraftOf(fields,
                                                      before.serviceAccount);
      const dropped = WebAnswers.one(fields, 'drop').match(/^owner\.(\d+)$/);
      if (dropped) {
        draft.owners.splice(Number(dropped[1]), 1);
      }
      out.state = Object.assign({}, before, { serviceAccount: draft });
      return out;
    }
    if (page === '/admin/applications/new') {
      const before = out.state || {};
      // A LOADED RFC 9728 DOCUMENT stays loaded: the server read the
      // original again for every redraw, and the page in hand already holds
      // what that reading answered.
      out.state = { loaded: before.loaded || null, draft: fields,
                    protocols: WebAnswers.familiesOf(fields, json),
                    view: switched,
                    tab: before.loaded ? 'fields' : undefined,
                    loadInput: before.loadInput };
      return out;
    }
    out.state = { draft: fields };
    return out;
  }

  // ---------------------------------------------------------------------------
  // 2a. A FIELD'S SEARCH (#459): the application page's Find, Previous,
  // Next and Add beside `appAllowedToDelegateTo`, `appAllowedToActOnBehalfOf`
  // (other applications) and `appDelegationSubjectGroup` (groups).
  //
  // THE FIELD GRID'S OWN MODEL, NOT A SECOND ONE. "+" and the bin are submit
  // buttons that draw the form again with every box kept; these are too, and
  // they differ only in that the redraw needs data — so the runtime asks
  // `GET /admin-api/applications` or `GET /admin-api/groups` (the lists the
  // Applications and Groups pages draw, rule 7: no console-only data path)
  // with `per=5`, and draws the answer under the box. Nothing is written: an
  // Add puts the value in a new box of the list, and the tab's Save writes
  // it, as it writes a box "+" made. These functions are pure, so the
  // parsing and the address are tested without a browser.
  // ---------------------------------------------------------------------------
  /**
   * Whether a page is an agent's or an agent host's, where its people are
   * searched for.
   *
   * @param page - the console path the form posts to
   * @returns true for the object's page and the create page
   */
  static isAgentPage(page: string): boolean {
    return AGENT_PAGES.indexOf(page) >= 0;
  }

  /**
   * A filter's fields without those of a field's search, which are no part
   * of the address the filter leads to.
   *
   * @param fields - the form's fields
   * @returns the fields without them
   */
  static withoutSearch(fields: Json): Json {
    const out: Json = {};
    Object.keys(fields || {}).forEach(function (name: string): void {
      if (!/^fg(find|kind|page)\./.test(name)) {
        out[name] = fields[name];
      }
    });
    return out;
  }

  /**
   * Whether a press is one of a field search's buttons.
   *
   * @param page - the console path the form posts to
   * @param fields - the form's fields, the submitter's among them
   * @returns true for Find, Previous, Next and Add on an application's grid
   */
  static isFieldSearch(page: string, fields: Json): boolean {
    return (WebAnswers.isXacmlSearch(page, fields) ||
            page === '/admin/applications/edit' ||
            page === SERVICE_ACCOUNT_PAGE || page === GROUP_OWNERS_PAGE ||
            page === ROLE_OWNERS_PAGE || page === APPLICATION_OWNERS_PAGE ||
            page === PEP_ROUTES_PAGE || AGENT_PAGES.indexOf(page) >= 0) &&
      (WebAnswers.has(fields, 'fgsearch') || WebAnswers.has(fields, 'fgadd'));
  }

  /**
   * Whether a press is a search of a field of Protocols → XACML that names
   * something of this realm (`web_xacml_fields.ts`).
   *
   * @param page - the console path the form posts to
   * @param fields - the form's fields, the submitter's among them
   * @returns true for one of them
   */
  static isXacmlSearch(page: string, fields: Json): boolean {
    return XacmlFields.isPage(page) &&
      (WebAnswers.has(fields, 'fgsearch') || WebAnswers.has(fields, 'fgadd')) &&
      XacmlFields.accepts(WebAnswers.fieldSearchOf(fields).attribute);
  }

  /**
   * Whether a press is a search of a field that is searched where it stands,
   * on whatever page it is (`AgentPeople.live()`).
   *
   * @param fields - the form's fields, the submitter's among them
   * @returns true for one of them
   */
  static isLiveSearch(fields: Json): boolean {
    return (WebAnswers.has(fields, 'fgsearch') ||
            WebAnswers.has(fields, 'fgadd')) &&
      XacmlFields.isLive(WebAnswers.fieldSearchOf(fields).attribute);
  }

  // `fgsearch` is `<attribute>` (Find: page one) or `<attribute>|<page>`
  // (Previous, Next); `fgadd` is `<attribute>|<value>`. An attribute name
  // holds no `|`, so the FIRST one splits and a value may hold more.
  /**
   * Reads which search a press asks for.
   *
   * @param fields - the form's fields
   * @returns `{ attribute, which, query, page, add }`; `add` is '' unless
   *   Add (or Use)
   */
  static fieldSearchOf(fields: Json): Json {
    const pressed = WebAnswers.has(fields, 'fgadd')
      ? WebAnswers.one(fields, 'fgadd') : WebAnswers.one(fields, 'fgsearch');
    const bar = pressed.indexOf('|');
    const attribute = bar < 0 ? pressed : pressed.slice(0, bar);
    const rest = bar < 0 ? '' : pressed.slice(bar + 1);
    const adding = WebAnswers.has(fields, 'fgadd');
    const shown = Number(WebAnswers.one(fields, 'fgpage.' + attribute)) || 1;
    return {
      attribute: attribute,
      // WHICH KIND a `parties` search asks for (#461): the toggle's value,
      // people unless it says applications. Ignored by the other kinds.
      // A service account's `owners` search (#600) asks people or GROUPS.
      which: ['applications', 'groups', 'agents'].indexOf(
        WebAnswers.one(fields, 'fgkind.' + attribute)) >= 0
        ? WebAnswers.one(fields, 'fgkind.' + attribute) : 'people',
      query: WebAnswers.one(fields, 'fgfind.' + attribute).trim(),
      // An Add keeps the page it was pressed on; the answer is clamped, so a
      // page the Add emptied comes back as the last one.
      page: adding ? shown : Math.max(1, Math.floor(Number(rest)) || 1),
      add: adding ? rest : ''
    };
  }

  // A REMOTE PEP'S ROUTE FORM'S APPLICATION CHOOSER (#1760): which form was
  // pressed — the route page's carries `from`, the route it edits — and
  // what the press leaves in the page's state (`state.pepRoute`), which
  // `XacmlPage.applicationChooser()` and `routeOfDraft()` draw from. A Use
  // or a Clear (`fgadd`, `application|<identifier>`, empty for Clear) puts
  // its value in the draft's `application` and closes the results; a Find,
  // Previous or Next keeps the draft and carries the page found.
  /**
   * The key of the route form a press came from.
   *
   * @param fields - the form's fields
   * @returns `new`, or `page-<route id>`
   */
  static pepRouteKeyOf(fields: Json): string {
    const from = WebAnswers.one(fields, 'from');
    return from ? 'page-' + from : 'new';
  }

  /**
   * What a route form's Application chooser press leaves in the page's
   * state.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @param prior - the page's `state.pepRoute` before the press, or null
   * @param found - a Find's, Previous's or Next's results
   *   (`fieldSearchFound()`), or null for a Use or a Clear
   * @returns `{ key, draft, find, chosen, label }`
   */
  //
  // THE AUTHORIZATION'S CHOOSERS (#1760) are the same presses on three
  // more attributes: `authzPolicy` (one existing policy; a Use also makes
  // the choice "an existing policy"), `authzRole.<action>` (a simple
  // route's roles for one action, several: a Use adds the role and ticks
  // the action, a press whose value starts `!` takes that role off), and
  // `authzResource` (the application's home page offered as the resource:
  // a Use puts it in the box). `find.attribute` says which chooser a Find
  // answered, so only that one draws results.
  //
  // THE ROUTE PAGE'S TABS ARE FORMS OF THEIR OWN (rcbj, 2026-11-15), each
  // posting `part`: the state keeps the last draft of EACH tab in
  // `drafts`, by part, so a press on one tab's chooser does not lose what
  // was typed on another (`XacmlPage.routeOfDraft()`). A form with no
  // part (Create a New Route) keeps `draft` alone, as before.
  static pepRouteState(fields: Json, prior: Json, found: Json): Json {
    const state = WebAnswers.pepRouteStateOf(fields, prior, found);
    const part = WebAnswers.one(fields, 'part');
    if (!part) {
      return state;
    }
    const before = prior && prior.key === state.key ? prior : null;
    const drafts = Object.assign({}, (before && before.drafts) || {});
    drafts[part] = state.draft;
    return Object.assign(state, { drafts: drafts });
  }

  // One press's state, `draft` the pressed form's fields.
  static pepRouteStateOf(fields: Json, prior: Json, found: Json): Json {
    const key = WebAnswers.pepRouteKeyOf(fields);
    const before = prior && prior.key === key ? prior : null;
    if (!WebAnswers.has(fields, 'fgadd')) {
      return { key: key, draft: fields,
               find: found ? Object.assign({}, found, {
                 attribute: WebAnswers.fieldSearchOf(fields).attribute })
                 : found,
               chosen: before ? before.chosen : '',
               label: before ? before.label : '' };
    }
    const asked = WebAnswers.fieldSearchOf(fields);
    const attribute = String(asked.attribute || '');
    const row = before && before.find && (before.find.rows || [])
      .filter(function (one: Json) {
        return one.value === asked.add;
      })[0];
    if (attribute === 'authzPolicy' || attribute === 'authzResource') {
      const draft = Object.assign({}, fields);
      draft[attribute] = asked.add;
      if (attribute === 'authzPolicy') {
        draft.authzKind = 'policy';
      }
      return { key: key, draft: draft, find: null,
               chosen: before ? before.chosen : '',
               label: before ? before.label : '' };
    }
    if (attribute.indexOf('authzRole.') === 0) {
      const action = attribute.slice('authzRole.'.length);
      const off = asked.add.charAt(0) === '!';
      const role = off ? asked.add.slice(1) : asked.add;
      const held = WebAnswers.all(fields, attribute).filter(function (one) {
        return one !== role;
      });
      const draft = Object.assign({}, fields);
      draft[attribute] = off || !role ? held : held.concat([role]);
      if (!off && role) {
        const ticked = WebAnswers.all(fields, 'authzActions');
        draft.authzActions = ticked.indexOf(action) >= 0 ? ticked
          : ticked.concat([action]);
      }
      return { key: key, draft: draft, find: null,
               chosen: before ? before.chosen : '',
               label: before ? before.label : '' };
    }
    const picked = attribute === 'application' ? asked.add : '';
    return { key: key,
             draft: Object.assign({}, fields, { application: picked }),
             find: null, chosen: picked,
             label: row ? String(row.label || '') : '' };
  }

  /**
   * Which list a route form's chooser asks (#1760).
   *
   * @param attribute - the chooser's attribute
   * @returns `applications`, `policies` or `roles`
   */
  static pepRouteKindOf(attribute: string): string {
    return attribute === 'authzPolicy' ? 'policies'
      : (String(attribute).indexOf('authzRole.') === 0 ? 'roles'
        : 'applications');
  }

  // A SINGLE-VALUED FIELD (#461) is one box, `field.<attribute>` with no
  // index, and the value REPLACES what it holds; a list gets a new box.
  /**
   * The form's fields with a value put in a new box of a list, after the
   * boxes it holds — or as they were when a box already holds it; for a
   * single-valued field, with the value in place of its one box's.
   *
   * @param fields - the form's fields
   * @param attribute - the list
   * @param value - the value
   * @returns the fields to draw
   */
  static withValueAdded(fields: Json, attribute: string,
                        value: string): Json {
    const out = Object.assign({}, fields);
    if (Object.prototype.hasOwnProperty.call(out, 'field.' + attribute)) {
      out['field.' + attribute] = value;
      return out;
    }
    const prefix = 'field.' + attribute + '.';
    let next = 0;
    let held = false;
    Object.keys(out).forEach(function (key) {
      if (key.indexOf(prefix) !== 0) {
        return;
      }
      const n = Number(key.slice(prefix.length));
      if (isFinite(n) && n >= next) {
        next = n + 1;
      }
      if (WebAnswers.one(out, key).trim() === value) {
        held = true;
      }
    });
    if (value && !held) {
      out[prefix + next] = value;
    }
    return out;
  }

  // A NAMED PASSKEY PROFILE'S APPLICATIONS BOX (#609) is ONE text box of
  // comma-separated values, as the profile's save reads it — not the grid's
  // boxes — so an Add appends the identifier to its text, once.
  /**
   * The values of a comma-separated box.
   *
   * @param text - the box's text
   * @returns its values, trimmed, empty ones left out
   */
  static listedValues(text: string): string[] {
    return String(text || '').split(/[,\n]/).map(function (one) {
      return one.trim();
    }).filter(Boolean);
  }

  /**
   * A comma-separated box's text with a value appended — or as it was when
   * it holds the value already, in any case.
   *
   * @param text - the box's text
   * @param value - the value to add
   * @returns the text to draw
   */
  static withListedValue(text: string, value: string): string {
    const held = WebAnswers.listedValues(text);
    const wanted = String(value || '').trim();
    if (!wanted || held.some(function (one) {
      return one.toLowerCase() === wanted.toLowerCase();
    })) {
      return held.join(', ');
    }
    return held.concat([wanted]).join(', ');
  }

  /**
   * The address of a field search's page of results.
   *
   * @param kind - `applications` or `groups`
   * @param asked - `fieldSearchOf()`'s answer
   * @param exclude - what to leave out: the application itself (for an
   *   application search) and what the list already holds
   * @returns the `/admin-api` path and query
   */
  static fieldSearchPath(kind: string, asked: Json, exclude: string[]): string {
    // A SERVICE ACCOUNT'S PUSH DESTINATION (#602) is found among the realm's
    // secret destinations and nothing else, paged on `destinationsPage`.
    // A ROUTE'S POLICY (#1760): the repository's search, only what a
    // route may choose. A ROUTE'S ROLES: the Roles page's own list, its
    // configured roles paged on `rolesPage` (rule 7: no new operation).
    if (kind === 'policies' || kind === 'roles') {
      const wanted = new URLSearchParams();
      if (asked.query) {
        wanted.append('q', asked.query);
      }
      wanted.append('per', String(kit.FIND_PER_PAGE));
      wanted.append(kind === 'roles' ? 'rolesPage' : 'page',
                    String(asked.page || 1));
      if (kind === 'policies') {
        wanted.append('routable', 'true');
      }
      return (kind === 'roles' ? '/admin-api/roles?'
                               : '/admin-api/xacml/policies?') +
        wanted.toString();
    }
    if (kind === 'destinations') {
      const found = new URLSearchParams();
      if (asked.query) {
        found.append('q', asked.query);
      }
      found.append('per', String(kit.FIND_PER_PAGE));
      found.append('destinationsPage', String(asked.page || 1));
      return '/admin-api/secret-destinations?' + found.toString();
    }
    // `parties` (#461) asks one of two lists, as the toggle says: the
    // Users page's or the Applications page's. The users list takes no
    // `exclude`, and needs none: the one value is replaced, not added to.
    // `owners` (#600) asks one of two lists too: the Users page's, or the
    // Groups page's, which leaves out the groups the table holds.
    // `principals` (#3256) asks one of all three.
    const ownerGroups = (kind === 'owners' || kind === 'principals') &&
      asked.which === 'groups';
    const people = ((kind === 'parties' || kind === 'principals') &&
                    !ownerGroups && asked.which !== 'applications') ||
                   (kind === 'owners' && !ownerGroups);
    const params = new URLSearchParams();
    if (asked.query) {
      params.append('q', asked.query);
    }
    params.append('per', String(kit.FIND_PER_PAGE));
    params.append('page', String(asked.page || 1));
    (people ? [] : exclude).forEach(function (one) {
      if (one) {
        params.append('exclude', one);
      }
    });
    return '/admin-api/' + (kind === 'groups' || ownerGroups ? 'groups'
      : people ? 'users' : 'applications') + '?' + params.toString();
  }

  /**
   * A field search's results, as the grid draws them, from the list's
   * answer.
   *
   * @param kind - `applications`, `groups` or `parties`
   * @param asked - `fieldSearchOf()`'s answer
   * @param answer - the list operation's JSON, or null when it failed
   * @returns `{ kind, which, query, page, pages, matched, rows, failed }`,
   *   each row `{ value, label }` — and, for `parties`, `kind` (`person` or
   *   `application`), the value its entry's DN ('' where it has none)
   */
  static fieldSearchFound(kind: string, asked: Json, answer: Json): Json {
    if (kind === 'owners' ||
        (kind === 'principals' && asked.which !== 'applications')) {
      return WebAnswers.ownerSearchFound(asked, answer);
    }
    if (kind === 'principals') {
      return WebAnswers.fieldSearchFound('parties', asked, answer);
    }
    if (kind === 'destinations') {
      return WebAnswers.destinationSearchFound(asked, answer);
    }
    if (kind === 'policies' || kind === 'roles') {
      const list = kind === 'roles' ? 'shownRoles' : 'policies';
      const good = !!answer && Array.isArray(answer[list]);
      const paging = kind === 'roles' ? (good && answer.paging) || {}
                                      : answer || {};
      return { kind: kind, which: '', query: asked.query,
               page: good ? Number(paging.page) || 1 : 1,
               pages: good ? Number(paging.pages) || 1 : 1,
               matched: good ? Number(answer.matched) || 0 : 0,
               rows: !good ? [] : answer[list].map(function (one: Json) {
                 return { value: String(one.name || ''),
                          label: String(one.description ||
                            (kind === 'policies' ? one.policyId || '' : '')),
                          generated: kind === 'policies'
                            ? String(one.pepRoute || '') : '' };
               }),
               failed: !good };
    }
    const parties = kind === 'parties';
    const people = parties && asked.which !== 'applications';
    const list = kind === 'groups' ? 'groups' : people ? 'users'
      : 'applications';
    const ok = !!answer && Array.isArray(answer[list]);
    const rows = !ok ? [] : kind === 'groups'
      ? answer.groups.map(function (one) {
        return { value: String(one.dn), label: String(one.cn || '') };
      })
      : people
        ? answer.users.map(function (one) {
          return { kind: 'person', value: String(one.dn || ''),
                   label: String(one.name || one.key || '') };
        })
        : parties
          ? answer.applications.map(function (one) {
            return { kind: 'application', value: String(one.dn || ''),
                     label: String(one.identifier) +
                       (one.name && one.name !== one.identifier
                         ? ' (' + String(one.name) + ')' : '') };
          })
          : answer.applications.map(function (one) {
            return { value: String(one.identifier),
                     label: one.name && one.name !== one.identifier
                       ? String(one.name) : '' };
          });
    return { kind: kind, which: parties ? (people ? 'people'
                                                  : 'applications') : '',
             query: asked.query,
             page: ok ? Number(answer.page) || 1 : 1,
             pages: ok ? Number(answer.pages) || 1 : 1,
             matched: ok ? Number(answer.matched) || 0 : 0,
             rows: rows, failed: !ok };
  }

  // A SERVICE ACCOUNT'S OWNER SEARCH (#600), from the Users or the Groups
  // list's answer: each row a person's or a group's DN (`value`), what it is
  // called, and its kind — a person's `key` too, so the page can tell the
  // account itself from somebody else.
  /**
   * An owner search's results, from the list's answer.
   *
   * @param asked - `fieldSearchOf()`'s answer
   * @param answer - the list operation's JSON, or null when it failed
   * @returns `{ kind, which, query, page, pages, matched, rows, failed }`
   */
  static ownerSearchFound(asked: Json, answer: Json): Json {
    const groups = asked.which === 'groups';
    const list = groups ? 'groups' : 'users';
    const ok = !!answer && Array.isArray(answer[list]);
    const rows = !ok ? [] : groups
      ? answer.groups.map(function (one) {
        return { kind: 'group', value: String(one.dn || ''),
                 label: String(one.cn || '') };
      })
      : answer.users.map(function (one) {
        return { kind: 'person', value: String(one.dn || ''),
                 label: String(one.name || one.key || ''),
                 key: String(one.key || '') };
      });
    return { kind: 'owners', which: groups ? 'groups' : 'people',
             query: asked.query,
             page: ok ? Number(answer.page) || 1 : 1,
             pages: ok ? Number(answer.pages) || 1 : 1,
             matched: ok ? Number(answer.matched) || 0 : 0,
             rows: rows, failed: !ok };
  }

  // A PUSH DESTINATION SEARCH (#602), from the Secret destinations list's
  // answer: each row a destination's DN (`value`), its name and provider,
  // and whether it can be pushed to now.
  /**
   * A push destination search's results, from the list's answer.
   *
   * @param asked - `fieldSearchOf()`'s answer
   * @param answer - the list operation's JSON, or null when it failed
   * @returns `{ kind, query, page, pages, matched, rows, failed }`
   */
  static destinationSearchFound(asked: Json, answer: Json): Json {
    const ok = !!answer && Array.isArray(answer.destinations);
    const paging = (ok && answer.destinationsPaging) || {};
    return { kind: 'destinations', query: asked.query,
             page: Number(paging.page) || 1,
             pages: Number(paging.pages) || 1,
             matched: ok ? Number(answer.matched !== undefined
               ? answer.matched : paging.total) || 0 : 0,
             rows: !ok ? [] : answer.destinations.map(function (one) {
               return { kind: 'destination', value: String(one.id || ''),
                        label: String(one.name || one.identifier || ''),
                        provider: String(one.provider || ''),
                        usable: one.usable !== false,
                        problems: (one.problems || []).map(String) };
             }),
             failed: !ok };
  }

  // ---------------------------------------------------------------------------
  // 3. THE REDRAWS
  // ---------------------------------------------------------------------------
  /**
   * The page's answer drawn again from an act's answer, or null where the
   * act's sentence is all there is to draw.
   *
   * @param page - the console path the form posts to
   * @param action - the form's action
   * @param fields - the form's fields
   * @param answer - the operation's answer
   * @param json - the answer of the page in hand
   * @param t - optional; the translator (#539), the default when left out
   * @returns `{ json, banner }` to draw in place, or null
   */
  static redraw(page: string, action: string, fields: Json, answer: Json,
                json: Json, t?: Json): Json {
    t = t || kit.context().t;
    const ok = !!(answer && answer.ok);
    const errors = (answer && answer.errors) ||
      (answer && answer.why ? [String(answer.why)] : []);
    // A REFUSED FORM OF PROTOCOLS → XACML with a searched field keeps what
    // was entered (#3028), under the refusal.
    const refused = !ok && XacmlFields.isPage(page)
      ? XacmlFields.refusedKey(action, fields) : '';
    if (refused) {
      const state = (json && json.state) || {};
      return { json: Object.assign({}, json, { state: Object.assign({}, state,
        { finds: {}, drafts: Object.assign({}, state.drafts,
                                           { [refused]: fields }) }) }),
               banner: kit.refusalBanner(errors.length ? errors
                                                       : ['Refused.']) };
    }
    if (page === '/admin/users/new' && !ok) {
      // THE REFUSAL FLOATS (#1066), in the sticky banner the application
      // screens use (`kit.flash()`), so it stays in view over a form a
      // reader has scrolled down; a `warn()` at the top of the body was
      // off-screen from the Create button that caused it. In English, as
      // every refusal is (#539).
      return { json: WebAnswers.newUserAgain(json, fields,
                                             WebAnswers.one(fields, 'view')),
               banner: kit.refusalBanner(errors.length ? errors
                 : ['Refused.'], 'Nobody was created.') };
    }
    // A POLICY EXPORT CHECKED, OR AN IMPORT THAT ASKS FIRST (#1713): the
    // Export and import tab drawn again with who signed the document, its
    // chain and the verdict — and for another realm's signer the question,
    // whose yes posts the same document again. A refusal stays in the
    // banner, in English as every refusal is (#539). An import that went in
    // is not drawn here: the page's profiles changed, so it is read again.
    if (page === '/admin/policies' &&
        (action === 'inspect' || (action === 'import' && !ok))) {
      const out = WebAnswers.copy(json);
      const inspection = answer && answer.chain ? answer
        : (answer && answer.inspection) || null;
      out.state = Object.assign({}, out.state || {}, {
        transfer: { document: WebAnswers.one(fields, 'document'),
                    inspection: inspection } });
      const asks = !!(answer && answer.needsTrust);
      return { json: out,
               banner: ok || asks ? ''
                 : kit.refusalBanner(errors.length ? errors : ['Refused.'],
                                     'Nothing was imported.') };
    }
    if (page === '/admin/users/edit' && !ok) {
      const out = WebAnswers.copy(json);
      out.state = { draft: fields, error: errors };
      return { json: out, banner: '' };
    }
    // A REFUSED MAPPING ROW (#564, P5): the Access types tab's XACML
    // mapping forms come back as typed, with the refusal under the box the
    // answer's `field` names, rather than as a sentence at the top of a
    // page the reader has scrolled away from.
    if (page === '/admin/applications' && !ok &&
        ['set-access-type-row', 'remove-access-type-row',
         'set-not-for-policy'].indexOf(action) >= 0) {
      const out = WebAnswers.copy(json);
      out.state = Object.assign({}, out.state || {}, {
        fgaMapping: { type: WebAnswers.one(fields, 'type'), action: action,
                      field: String((answer && answer.field) || ''),
                      errors: errors.length ? errors : ['Refused.'],
                      draft: fields } });
      return { json: out, banner: '' };
    }
    // AN OWNER OR THE DESTINATION SAVED AT ONCE (#602): the page drawn
    // again in place — the search results kept, so a second owner is one
    // more press — with the account as the answer now holds it and the
    // sentence beside the block it changed.
    const immediate = ['add-service-account-owner',
                       'remove-service-account-owner',
                       'set-service-account-destination'];
    if (page === SERVICE_ACCOUNT_PAGE && immediate.indexOf(action) >= 0) {
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const draft = WebAnswers.serviceAccountDraftOf(fields,
                                                      before.serviceAccount);
      const where = action === 'set-service-account-destination'
        ? 'destination' : 'owners';
      if (ok && answer.account && out.serviceAccount) {
        const now = answer.account;
        out.serviceAccount.owners = now.owners || [];
        out.serviceAccount.destination = now.destination || null;
        out.serviceAccount.secretName = now.secretName || null;
        if (out.serviceAccount.rotation) {
          out.serviceAccount.rotation.rotates = !!now.destination;
        }
        draft.secretName = now.secretName || '';
      }
      draft.notice = ok ? String(answer.message || '') : '';
      draft.error = ok ? [] : (errors.length ? errors : ['Refused.']);
      draft.at = where;
      out.state = Object.assign({}, before, { serviceAccount: draft });
      return { json: out, banner: '' };
    }
    // A GROUP'S OWNER ADDED OR TAKEN OFF (#603): the page drawn again in
    // place, the group's owners as the answer holds them, the search kept
    // so a second owner is one more press, and the sentence above the table.
    if (page === GROUP_OWNERS_PAGE &&
        (action === 'add-owner' || action === 'remove-owner')) {
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const kept = before.groupOwners || {};
      if (ok && Array.isArray(answer.owners) && out.group) {
        out.group.owners = answer.owners;
      }
      out.state = Object.assign({}, before, { groupOwners: {
        find: kept.find || null,
        notice: ok ? String(answer.message || '') : '',
        error: ok ? [] : (errors.length ? errors : ['Refused.']) } });
      return { json: out, banner: '' };
    }
    // A ROLE'S OWNER ADDED OR TAKEN OFF (#604): the group's arrangement, the
    // role's owners in `role.owners` and the page's `state.roleOwners`.
    if (page === ROLE_OWNERS_PAGE &&
        (action === 'add-owner' || action === 'remove-owner')) {
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const kept = before.roleOwners || {};
      if (ok && Array.isArray(answer.owners) && out.role) {
        out.role.owners = answer.owners;
      }
      out.state = Object.assign({}, before, { roleOwners: {
        find: kept.find || null,
        notice: ok ? String(answer.message || '') : '',
        error: ok ? [] : (errors.length ? errors : ['Refused.']) } });
      return { json: out, banner: '' };
    }
    // AN APPLICATION'S OWNER ADDED OR TAKEN OFF (#604): its owners are in
    // the page data (`page.owners`), its state in `applicationOwners`.
    if (page === APPLICATION_OWNERS_PAGE &&
        (action === 'add-owner' || action === 'remove-owner')) {
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const kept = before.applicationOwners || {};
      if (ok && Array.isArray(answer.owners) && out.page) {
        out.page.owners = answer.owners;
      }
      out.state = Object.assign({}, before, { applicationOwners: {
        find: kept.find || null,
        notice: ok ? String(answer.message || '') : '',
        error: ok ? [] : (errors.length ? errors : ['Refused.']) } });
      return { json: out, banner: '' };
    }
    // CLOSED TO ITS OWNERS, SET OR CLEARED (#607): the Owners tab's checkbox
    // on any of the four pages, drawn again in place — the ownership facts
    // where that page keeps them, the mark as the answer holds it, and the
    // answer's sentence beside the checkbox (`state.ownerProtection`).
    if (action === 'set-protected' &&
        (page === GROUP_OWNERS_PAGE || page === ROLE_OWNERS_PAGE ||
         page === APPLICATION_OWNERS_PAGE || page === SERVICE_ACCOUNT_PAGE)) {
      const out = WebAnswers.copy(json);
      const holder = page === ROLE_OWNERS_PAGE ? out.role
        : (page === APPLICATION_OWNERS_PAGE ? out.page
          : (page === SERVICE_ACCOUNT_PAGE ? out.serviceAccount : out));
      if (ok && holder && holder.ownership) {
        const marked = answer.ownerProtected === true;
        const reasons = (holder.ownership.reasons || [])
          .filter(function (one: string) {
            return one !== OWNER_MARK_REASON;
          }).concat(marked ? [OWNER_MARK_REASON] : []);
        holder.ownership = Object.assign({}, holder.ownership, {
          marked: marked, reasons: reasons, protected: reasons.length > 0 });
      }
      out.state = Object.assign({}, out.state || {}, { ownerProtection: {
        notice: ok ? String(answer.message || '') : '',
        error: ok ? [] : (errors.length ? errors : ['Refused.']) } });
      return { json: out, banner: '' };
    }
    // A REFUSED SERVICE ACCOUNT SAVE (#600) keeps the table, the search and
    // the destination as they were, with the refusal above the table.
    if (page === SERVICE_ACCOUNT_PAGE && !ok) {
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const draft = WebAnswers.serviceAccountDraftOf(fields,
                                                      before.serviceAccount);
      draft.error = errors.length ? errors : ['Refused.'];
      draft.at = 'owners';
      out.state = Object.assign({}, before, { serviceAccount: draft });
      return { json: out, banner: '' };
    }
    if (CREATE_PAGES.indexOf(page) >= 0 && !ok) {
      const out = WebAnswers.copy(json);
      out.state = { draft: fields, error: errors.length ? errors
        : ['Refused.'] };
      return { json: out, banner: '' };
    }
    if (page === '/admin/applications/edit' && !ok) {
      const out = WebAnswers.copy(json);
      out.state = { draft: fields, error: errors };
      return { json: out, banner: '' };
    }
    if (page === '/admin/applications/new') {
      return WebAnswers.newApplicationRedraw(action, fields, answer, json, t);
    }
    if (page === '/admin/pki/certificate' && answer && answer.workbench) {
      // THE WORKBENCH'S NEXT DRAFT, refused or not: a refusal that drew the
      // form empty would be worse than the refusal.
      const out = WebAnswers.copy(json);
      out.workbench = answer.workbench;
      // A success's fallback word is translated; a refusal's words are the
      // server's, in English.
      const message = ok ? String(answer.why || answer.message ||
                                  t.text('consoleAnswers.done'))
        : errors.join(' ');
      return { json: out,
               banner: ok ? kit.note(kit.esc(message))
                          : kit.warn(kit.esc(message), 'That was refused') };
    }
    // A VERIFICATION STARTED: the Verifier request tab drawn again with the
    // hand-off panel for it (`state.verifierStart`) — the QR code, the
    // openid4vp:// URI with a Copy button, the same-device wallet link —
    // where the strip showed only the answer's sentence. A refusal is the
    // strip's, in the server's words.
    if (page === '/admin/vc' && action === 'start' && ok &&
        answer.requestUri) {
      const out = WebAnswers.copy(json);
      out.state = Object.assign({}, out.state || {}, {
        verifierStart: { state: answer.state || '',
                         requestUri: answer.requestUri,
                         walletUrl: answer.walletUrl || '',
                         expiresAt: answer.expiresAt || '',
                         format: answer.format || '',
                         mode: answer.mode || '' } });
      return { json: out, banner: kit.note(kit.esc(answer.message || '')) };
    }
    if (page === '/admin/oidfed' && ok && answer.resolution) {
      const out = WebAnswers.copy(json);
      out.resolution = answer.resolution;
      return { json: out, banner: kit.note(kit.esc(answer.message || '')) };
    }
    // A GARBAGE COLLECTION'S FIGURES (#611): Monitoring → Node Health drawn
    // again in place with each isolate's heap before and after above the
    // processes table (`state.collected`), where a notice would have said
    // only the total. A refusal is the strip's, in the server's words.
    if (page === NODE_HEALTH_PAGE && action === 'collect-garbage') {
      const out = WebAnswers.copy(json);
      out.state = Object.assign({}, out.state || {},
                                { collected: ok ? answer : null });
      return { json: out,
               banner: ok ? '' : kit.warn(kit.esc(errors.join(' ') ||
                                                  'Refused.')) };
    }
    // A REFUSED NEW NAMED POLICY (#841). The New policy form posts
    // `newProfile`. A validation failure used to navigate to `?error=`,
    // which draws that form blank and drops every field the reader typed.
    // The posted fields are kept in `state.policyDrafts` under the form's
    // own key (`passkey-new`, not the typed name), and the refusal is drawn
    // on the form. Keying by the form rather than the typed name means a
    // name that matches a stored profile does not land on that profile's
    // form. (The key was `<kind>-apps` while the form searched for
    // applications, #609; #1235 took the search away.)
    if (page === POLICIES_PAGE && !ok &&
        WebAnswers.one(fields, 'newProfile') === '1') {
      const kindId = action === 'save-named-authn-policy' ? 'authn'
        : String(action || '').replace(/^save-/, '')
          .replace(/-policy$/, '');
      const key = kindId + '-new';
      const out = WebAnswers.copy(json);
      const before = out.state || {};
      const drafts = Object.assign({}, before.policyDrafts || {});
      drafts[key] = fields;
      const saveErrors = Object.assign({}, before.policySaveErrors || {});
      saveErrors[key] = errors.length ? errors : ['Refused.'];
      out.state = Object.assign({}, before, {
        policyDrafts: drafts, policySaveErrors: saveErrors });
      return { json: out, banner: '' };
    }
    // A REFUSED AUDIT EXPORT DESTINATION (#641). The add form and each
    // update form are drawn from the saved destinations. A refusal was
    // never saved, and the notice navigation drew the add form empty,
    // which dropped every field the reader had typed. The posted fields
    // stay in `state.auditExportDraft`. A success stays a notice, so the
    // form comes back clear once the destination is stored. Enable,
    // disable, remove and test are not this form.
    if (page === '/admin/audit-export' && !ok &&
        (action === 'add' || action === 'update')) {
      const out = WebAnswers.copy(json);
      out.state = Object.assign({}, out.state || {}, {
        auditExportDraft: { action: action, fields: fields || {} } });
      return { json: out,
               banner: kit.refusalBanner(errors.length ? errors
                 : ['Refused.'], 'The destination was not saved.') };
    }
    return null;
  }

  // The new-application form's three answers that put something into the
  // form rather than writing: a loaded RFC 9728 document, a generated
  // secret, and a refused create.
  /**
   * The new-application page drawn again from an act's answer.
   *
   * @param action - the form's action
   * @param fields - the form's fields
   * @param answer - the operation's answer
   * @param json - the answer of the page in hand
   * @param t - optional; the translator (#539), the default when left out
   * @returns `{ json, banner }`, or null
   */
  static newApplicationRedraw(action: string, fields: Json, answer: Json,
                              json: Json, t?: Json): Json {
    t = t || kit.context().t;
    const ok = !!(answer && answer.ok);
    const errors = (answer && answer.errors) || [];
    const out = WebAnswers.copy(json);
    const before = out.state || {};
    if (action === 'load-resource-metadata') {
      out.state = ok
        ? { loaded: answer, loadInput: { url: answer.url } }
        : { loadError: true, error: errors,
            errorTitle: 'The protected resource metadata was not loaded.',
            loadInput: { document: WebAnswers.one(fields, 'document'),
                         url: WebAnswers.one(fields, 'url') } };
      return { json: out, banner: '' };
    }
    if (action === 'generate-secret' && ok) {
      // The secret into its box, and the method a secret is presented by
      // where nothing (or `none`) was ticked: RFC 7591 section 2's default.
      const draft = Object.assign({}, fields, {
        'field.oauthClientSecret': answer.clientSecret });
      const methodKeys = Object.keys(fields).filter(function (key) {
        return /^field\.oauthTokenEndpointAuthMethod(\.\d+)?$/.test(key);
      });
      const asked = methodKeys.filter(function (key) {
        const value = WebAnswers.one(fields, key).trim();
        return value !== '' && value !== 'none';
      });
      if (!asked.length) {
        methodKeys.forEach(function (key) {
          delete draft[key];
        });
        draft['field.oauthTokenEndpointAuthMethod.0'] = 'client_secret_basic';
      }
      out.state = { loaded: before.loaded || null, draft: draft,
                    protocols: WebAnswers.familiesOf(fields, json),
                    view: WebAnswers.one(fields, 'view'),
                    tab: before.loaded ? 'fields' : undefined,
                    loadInput: before.loadInput,
                    // TEXT: the page escapes it where it draws it.
                    notice: t.text('consoleAnswers.secretGenerated') };
      return { json: out, banner: '' };
    }
    if (action === 'create' && !ok) {
      out.state = { loaded: before.loaded || null, draft: fields,
                    protocols: WebAnswers.familiesOf(fields, json),
                    view: WebAnswers.one(fields, 'view'),
                    tab: before.loaded ? 'fields' : undefined,
                    loadInput: before.loadInput,
                    error: errors.length ? errors
                      : [String((answer && answer.why) || 'Refused.')],
                    errorTitle: 'The application was not created.' };
      return { json: out, banner: '' };
    }
    return null;
  }

  // Fill on the new-user form (development only): the invented person for
  // the username typed, put into every box nobody has typed in — what was
  // typed is never overwritten, so pressing it twice loses nothing.
  /**
   * The new-user page filled from the invented person.
   *
   * @param fields - the form's fields
   * @param answer - `GET /admin-api/users/new?invent=` answered
   * @param json - the answer of the page in hand
   * @param t - optional; the translator (#539), the default when left out
   * @returns `{ json, banner }`
   */
  static filled(fields: Json, answer: Json, json: Json, t?: Json): Json {
    t = t || kit.context().t;
    const username = WebAnswers.one(fields, 'username').trim();
    if (!answer || !answer.invented) {
      return { json: WebAnswers.newUserAgain(json, fields,
                                             WebAnswers.one(fields, 'view')),
               // A refused Fill floats like a refused create (#1066).
               banner: kit.refusalBanner([(answer && answer.inventRefused) ||
                 'Nothing was filled in.'], 'Nothing was filled in.') };
    }
    const posted = kit.gridValuesFromDraft(fields, json.longTextAttributes);
    const merged = {};
    Object.keys(answer.invented).forEach(function (name) {
      merged[name] = [].concat(answer.invented[name]).map(String);
    });
    Object.keys(posted).forEach(function (name) {
      const typed = (posted[name] || []).filter(function (one) {
        return String(one) !== '';
      });
      if (typed.length) {
        merged[name] = typed;
      }
    });
    const out = WebAnswers.newUserAgain(json, fields,
                                        WebAnswers.one(fields, 'view'));
    out.prefill.draft = null;
    out.prefill.fields = merged;
    return { json: out,
             banner: '<div class="ok">' +
               t.html('consoleAnswers.filled', { username: username }) +
               '</div>' };
  }

  // ---------------------------------------------------------------------------
  // WHERE AN ACT LANDS, WHERE IT IS NOT THE PAGE ITS FORM WAS ON (#446).
  //
  // The server-rendered console's handlers each chose a target, and two sent
  // the reader somewhere the form was not: a new APPLICATION is looked at
  // next, on its own drill-down rather than an empty create form, and a
  // GROUP acted on lands on that group — a create on the group it made,
  // because the next thing anybody does with a new group is put somebody in
  // it and the Add member control is on the drill-down. A refusal stays put,
  // beside the form that produced it. Every other act goes back to its
  // page (`ConsoleRuntime.submit()`).
  //
  // A REMOTE PEP ROUTE'S OWN PAGE (#1760) is the third: a save lands on the
  // route as it is now called, because a rename changes the id its address
  // names, and a removal on the PEP's Configured Routes, the route being
  // gone. The fragment is kept, and the notice goes before it. A ROUTE
  // CREATED on the PEP's Create a New Route tab lands on its own page, as a
  // new application does (rcbj, 2026-11-14).
  // ---------------------------------------------------------------------------
  /**
   * The console path an act's answer is drawn on, where it is not `back`.
   *
   * @param page - the console path the form posts to
   * @param action - the form's action
   * @param answer - the operation's answer
   * @param back - the page and list view the form was on
   * @param fields - optional; the form's fields
   * @returns the path, query and fragment, without the notice, or null
   *   for `back`
   */
  static landing(page: string, action: string, answer: Json,
                 back: string, fields?: Json): string | null {
    if (!answer || !answer.ok) {
      return null;
    }
    const at = new URL(back, 'https://console.invalid');
    if (page === '/admin/applications/new' && action === 'create' &&
        answer.application && answer.application.identifier) {
      return '/admin/applications?' + new URLSearchParams({
        application: String(answer.application.identifier) }).toString();
    }
    // A PERSON DELETED (2026-11-16) has no page left to come back to: the
    // list the page was reached from, without the person.
    if (page === '/admin/users' && action === 'delete') {
      at.searchParams.delete('user');
      const query = at.searchParams.toString();
      return '/admin/users' + (query ? '?' + query : '');
    }
    // A ROLE MADE ON NEW ROLE (#1132) lands on its page, under the name it
    // was registered by: `<role>@<application>` for an application's own.
    if (page === '/admin/roles/new' && action === 'create-role' &&
        fields && fields.role) {
      const forApplication = WebAnswers.one(fields, 'application').trim();
      const name = WebAnswers.one(fields, 'role').trim() +
        (forApplication ? '@' + forApplication : '');
      return '/admin/roles?' + new URLSearchParams({ role: name }).toString();
    }
    // A POLICY MADE ON NEW POLICY (#1132) lands on its kind's named
    // policies; its form posts to the policies page's own path.
    if (page === POLICIES_PAGE && at.pathname === '/admin/policies/new' &&
        (WebAnswers.one(fields || {}, 'newProfile') === '1' ||
         action === 'save-named-authn-policy')) {
      const kindId = action === 'save-named-authn-policy' ? 'authn'
        : String(action || '').replace(/^save-/, '').replace(/-policy$/, '');
      return '/admin/policies#' + kindId + '-sub-named';
    }
    // A DESTINATION ADDED ON ITS CREATE PAGE (#1132) lands on the register.
    if (page === '/admin/secret-destinations/new' &&
        action === 'add-destination') {
      return '/admin/secret-destinations#destinations';
    }
    // A SOURCE ADDED ON ITS CREATE PAGE (#1132) lands on the register.
    if (page === '/admin/attribute-sources/new' && action === 'add-source') {
      return '/admin/attribute-sources#sources';
    }
    // A DEVICE REGISTERED ON ITS CREATE PAGE (#1132) lands on the device.
    if (page === '/admin/devices/new' && action === 'create' &&
        answer.device && answer.device.id) {
      return '/admin/devices?' + new URLSearchParams({
        device: String(answer.device.id) }).toString();
    }
    // AN AGENT REGISTERED ON ITS CREATE PAGE (#3256) lands on the agent.
    if (page === '/admin/agents/new' && action === 'create' &&
        answer.agent && answer.agent.id) {
      return '/admin/agents?' + new URLSearchParams({
        agent: String(answer.agent.id) }).toString();
    }
    // A HOST CREATED ON ITS CREATE PAGE (#3271) lands on the host, and a
    // deleted one on the list it is not on any more.
    if (page === '/admin/agent-hosts/new' && action === 'create' &&
        answer.host && answer.host.id) {
      return '/admin/agent-hosts?' + new URLSearchParams({
        host: String(answer.host.id) }).toString();
    }
    if (page === '/admin/agent-hosts' && action === 'delete') {
      return page;
    }
    if (page === '/admin/groups/new' && action === 'create' && answer.dn) {
      return '/admin/groups?' + new URLSearchParams({
        group: String(answer.dn) }).toString();
    }
    if (page === '/admin/groups' && answer.dn &&
        (action === 'create' || action === 'add-member')) {
      at.searchParams.set('group', String(answer.dn));
      return '/admin/groups?' + at.searchParams.toString();
    }
    if (page === '/admin/xacml/peps' &&
        at.pathname === '/admin/xacml/pep/route') {
      const pep = String(at.searchParams.get('pep') || '');
      // The save lands back on the tab its form is on (rcbj, 2026-11-15: a
      // form stays in its tab): each of the route page's editing tabs posts
      // `part`, and the tab is `xacml-route-tab-<part>`
      // (`XacmlPage.ROUTE_*_TAB`). A form with no part (an older page)
      // lands on Settings, the tab Edit the route became.
      if (action === 'set-pep-route' && fields && fields.id) {
        const part = WebAnswers.one(fields, 'part');
        const tab = ['settings', 'authentication', 'authorization',
                     'identity'].indexOf(part) >= 0 ? part : 'settings';
        return '/admin/xacml/pep/route?' + new URLSearchParams({
          pep: pep, route: String(fields.id) }).toString() +
          '#xacml-route-tab-' + tab;
      }
      if (action === 'remove-pep-route') {
        return '/admin/xacml/pep?' + new URLSearchParams({
          pep: pep }).toString() + '#xacml-pep-proxy-routes';
      }
    }
    // A REMOTE PEP LISTENER'S OWN PAGE (rcbj, 2026-11-15), the route
    // page's arrangement: a save stays on the listener (its id is fixed),
    // a removal lands on the PEP's Configured Listeners.
    if (page === '/admin/xacml/peps' &&
        at.pathname === '/admin/xacml/pep/listener') {
      const pep = String(at.searchParams.get('pep') || '');
      if (action === 'set-pep-listener' && fields && fields.id) {
        return '/admin/xacml/pep/listener?' + new URLSearchParams({
          pep: pep, listener: String(fields.id) }).toString();
      }
      // The environment listener's tuning posts `listener`, not `id`.
      if (action === 'set-pep-environment-tuning' && fields &&
          fields.listener) {
        return '/admin/xacml/pep/listener?' + new URLSearchParams({
          pep: pep, listener: String(fields.listener) }).toString();
      }
      if (action === 'remove-pep-listener') {
        return '/admin/xacml/pep?' + new URLSearchParams({
          pep: pep }).toString() + '#xacml-pep-listeners-configured';
      }
    }
    // REMOTE PEP CLUSTERS (#1760): a cluster created lands on its page, a
    // cluster deleted on the PEP clusters tab, and a cluster route's page
    // the PEP route page's way.
    if (page === '/admin/xacml/peps' && action === 'create-pep-cluster' &&
        answer.cluster) {
      return '/admin/xacml/pep-cluster?' + new URLSearchParams({
        cluster: String(answer.cluster) }).toString();
    }
    if (page === '/admin/xacml/peps' && action === 'delete-pep-cluster') {
      return '/admin/xacml#xacml-tab-pep-clusters';
    }
    if (page === '/admin/xacml/peps' &&
        at.pathname === '/admin/xacml/pep-cluster/route') {
      const cluster = String(at.searchParams.get('cluster') || '');
      if (action === 'set-pep-cluster-route' && fields && fields.id) {
        const part = WebAnswers.one(fields, 'part');
        const tab = ['settings', 'authentication', 'authorization',
                     'identity'].indexOf(part) >= 0 ? part : 'settings';
        return '/admin/xacml/pep-cluster/route?' + new URLSearchParams({
          cluster: cluster, route: String(fields.id) }).toString() +
          '#xacml-route-tab-' + tab;
      }
      if (action === 'remove-pep-cluster-route') {
        return '/admin/xacml/pep-cluster?' + new URLSearchParams({
          cluster: cluster }).toString() + '#xacml-pep-proxy-routes';
      }
    }
    if (page === '/admin/xacml/peps' &&
        at.pathname === '/admin/xacml/pep-cluster') {
      const cluster = String(at.searchParams.get('cluster') ||
                             (fields && fields.cluster) || '');
      if (action === 'set-pep-cluster-route' && fields && fields.id &&
          !fields.from) {
        return '/admin/xacml/pep-cluster/route?' + new URLSearchParams({
          cluster: cluster, route: String(fields.id) }).toString();
      }
      if (action === 'remove-pep-cluster-route') {
        return '/admin/xacml/pep-cluster?' + new URLSearchParams({
          cluster: cluster }).toString() + '#xacml-pep-proxy-routes';
      }
    }
    if (page === '/admin/xacml/peps' && at.pathname === '/admin/xacml/pep') {
      const pep = String(at.searchParams.get('pep') ||
                         (fields && fields.name) || '');
      if (action === 'set-pep-route' && fields && fields.id && !fields.from) {
        return '/admin/xacml/pep/route?' + new URLSearchParams({
          pep: pep, route: String(fields.id) }).toString();
      }
      // A route removed from the Configured Routes table stays there.
      if (action === 'remove-pep-route') {
        return '/admin/xacml/pep?' + new URLSearchParams({
          pep: pep }).toString() + '#xacml-pep-proxy-routes';
      }
      // A LISTENER DEFINED on Create a new listener lands on its own page.
      if (action === 'set-pep-listener' && fields && fields.id) {
        return '/admin/xacml/pep/listener?' + new URLSearchParams({
          pep: pep, listener: String(fields.id) }).toString();
      }
    }
    return null;
  }

  // ---------------------------------------------------------------------------
  // 1. THE SECRETS SHOWN ONCE
  // ---------------------------------------------------------------------------
  // THE TRAIL OF A PAGE SHOWN ONCE ABOUT A PERSON (#1068): Admin console ›
  // Users › <the person> › <what happened>. Users and the person are links,
  // so the list and the person's own page are one click away; the leaf is
  // never a link (rule 7a). With no username, Users alone.
  /**
   * The `up` of a page shown once about a person.
   *
   * @param username - the person's username, or nothing
   * @param leaf - the page's title
   * @returns the `up` the shell's trail reads
   */
  static personTrail(username: Json, leaf: string): Json {
    const name = String(username == null ? '' : username);
    return { href: '/admin/users', leaf: leaf,
             via: name
               ? [{ label: name,
                    href: '/admin/users' + kit.queryWith({ user: name }, {}) }]
               : [] };
  }

  /**
   * The page an answer carrying a secret is drawn as, or null.
   *
   * @param page - the console path the form posts to
   * @param action - the form's action
   * @param fields - the form's fields
   * @param answer - the operation's answer
   * @param env - `base` (this realm's absolute root, for a link somebody
   *   will paste) and `back` (the page the form was on)
   * @param t - optional; the translator (#539), the default when left out
   * @returns `{ title, active, up?, html }`, or null
   */
  static once(page: string, action: string, fields: Json, answer: Json,
              env: Json, t?: Json): Json {
    if (!answer || !answer.ok) {
      return null;
    }
    t = t || kit.context().t;
    const back = String((env && env.back) || '/admin');
    if (page === '/admin/users/new' && action === 'create') {
      const title = t.text('consoleAnswers.once.userCreated');
      return { title: title,
               active: '/admin/users',
               up: WebAnswers.personTrail(answer.username, title),
               html: WebAnswers.createdUser(answer, env, t) };
    }
    if (answer.keytab) {
      return { title: t.text('consoleAnswers.once.keytab'),
               active: answer.username ? '/admin/users'
                                       : '/admin/kerberos/principals',
               html: WebAnswers.keytab(answer, t) };
    }
    // A MESSAGE-SIGNING CERTIFICATE'S FILES (#521), issued to a person from
    // their page or to an application from its Credentials section: the
    // only copy of the key, drawn once as the TLS client certificate's is.
    if ((page === '/admin/users' || page === '/admin/applications') &&
        action === 'issue-signing-certificate' && answer.files) {
      const title = t.text('consoleAnswers.once.signingCertificate');
      return { title: title, active: page,
               up: page === '/admin/users'
                 ? WebAnswers.personTrail(answer.user ||
                                          WebAnswers.one(fields, 'user'),
                                          title)
                 : undefined,
               html: WebAnswers.signingCertificate(answer, fields, back, t) };
    }
    if (page === '/admin/users' &&
        (answer.password || answer.resetUrl || answer.appPassword)) {
      return { title: t.text('consoleAnswers.once.credentialReset'),
               active: '/admin/users',
               up: WebAnswers.personTrail(answer.username,
                 t.text('consoleAnswers.once.credentialReset')),
               html: WebAnswers.credentialReset(answer, back, t) };
    }
    if (page === '/admin/realms' && answer.password) {
      return { title: t.text('consoleAnswers.once.realmCreated'),
               active: '/admin/realms',
               html: WebAnswers.realmCreated(answer, env, t) };
    }
    // A PIV SLOT CERTIFICATE ISSUED FROM THE ENROLMENT FORM, or an
    // ESCROWED KEY RECOVERED (#1955 P2): drawn once, in place, as every
    // credential this console hands over is.
    if (page === '/admin/hardware-tokens' &&
        (action === 'enrol-piv' || action === 'recover-key')) {
      const title = t.text(action === 'enrol-piv'
        ? 'consoleAnswers.once.pivCertificate'
        : 'consoleAnswers.once.pivKey');
      return { title: title, active: page,
               html: WebAnswers.pivAnswer(answer, action, back, t) };
    }
    // AN SSH USER CERTIFICATE AN ADMINISTRATOR ISSUED (#2071), from the SSH
    // tab or a person's SSH sub-tab: public, but drawn once, in place, so
    // it can be copied beside the private key it certifies. From the
    // person's sub-tab the trail names the person.
    if (page === '/admin/hardware-tokens' && action === 'issue-ssh' &&
        answer.ok && answer.certificate) {
      const title = t.text('consoleAnswers.once.sshCertificate');
      const who = String(answer.username ||
                         WebAnswers.one(fields, 'username') || '');
      return { title: title, active: page,
               up: /^\/admin\/users/.test(back) && who
                 ? WebAnswers.personTrail(who, title) : undefined,
               html: WebAnswers.sshCertificate(answer, back, t) };
    }
    if (answer.hmacKey) {
      return { title: t.text('consoleAnswers.once.eabKey'),
               active: '/admin/cert-issuance',
               html: WebAnswers.eabKey(answer, back, t) };
    }
    if (answer.challenge && page === '/admin/scep') {
      return { title: t.text('consoleAnswers.once.scep'),
               active: '/admin/cert-issuance',
               html: WebAnswers.scepChallenge(answer, back, t) };
    }
    if (page === '/admin/applications' && action === 'generate-did-key' &&
        answer.privateJwk) {
      return { title: t.text('consoleAnswers.once.didKey'),
               active: '/admin/applications',
               html: WebAnswers.didKey(answer, fields, back, t) };
    }
    // A TLS CLIENT CERTIFICATE'S FILES, issued to a person from their Key
    // pairs section or to an application from its Credentials section. The
    // only copy of the key, drawn once.
    if ((page === '/admin/users' || page === '/admin/applications') &&
        action === 'issue-tls-client-certificate' && answer.files) {
      const title = t.text('consoleAnswers.once.tlsClientCertificate');
      return { title: title, active: page,
               up: page === '/admin/users'
                 ? WebAnswers.personTrail(answer.user ||
                                          WebAnswers.one(fields, 'user'),
                                          title)
                 : undefined,
               html: WebAnswers.tlsClientCertificate(answer, fields, back,
                                                     t) };
    }
    // A PEP's listener certificate, issued from the PEP's own page. Remote
    // PEPs is a TAB of `/admin/xacml`, never a page: the section, the trail
    // and the way back name the tab and the PEP's page (2026-11-15), where
    // `/admin/xacml/peps` answered "is not a page of this console". Its
    // Back to Remote PEPs is the tab; the PEP's own page is a crumb.
    if (page === '/admin/xacml/peps' &&
        action === 'issue-pep-certificate' && answer.privateKeyPem) {
      const title = t.text('consoleAnswers.once.pepCertificate');
      const pep = String(answer.pep || WebAnswers.one(fields, 'name') || '');
      const via = [{ label: t.text('console.nav.xacml-peps'),
                     href: '/admin/xacml#xacml-tab-peps' }];
      return { title: title,
               active: '/admin/xacml',
               up: { href: '/admin/xacml', leaf: title,
                     via: pep
                       ? via.concat([{ label: pep, href: back }])
                       : via },
               html: WebAnswers.pepCertificate(answer, t) };
    }
    // A PEP'S ASSERTION KEY CERTIFIED FROM ITS OWN REQUEST (#1827's
    // follow-up, phase 3): the certificate, its kid and urn, and the
    // environment the PEP is started with. No private key is in it — this
    // service never had one — so the page is drawn once for the reader to
    // copy the environment, not to save a secret.
    if (page === '/admin/xacml/peps' &&
        action === 'issue-pep-credential' && answer.ok &&
        answer.certificatePem) {
      const title = t.text('consoleAnswers.once.pepCredential');
      return { title: title,
               active: '/admin/xacml',
               up: { href: '/admin/xacml', leaf: title,
                     via: [{ label: t.text('console.nav.xacml-peps'),
                             href: '/admin/xacml#xacml-tab-peps' }] },
               html: WebAnswers.pepCredential(answer, back, t) };
    }
    // A JOIN THAT DISCARDED A PEP'S OWN CONFIGURATION (#1760): the
    // documents it held, offered once as a download, since the PEP no
    // longer holds them.
    if (page === '/admin/xacml/peps' &&
        action === 'add-pep-cluster-member' && answer.discarded) {
      const title = t.text('consoleAnswers.cluster.discardedTitle');
      return { title: title,
               active: '/admin/xacml',
               up: { href: '/admin/xacml', leaf: title,
                     via: [{ label: t.text('console.nav.xacml-pep-clusters'),
                             href: '/admin/xacml#xacml-tab-pep-clusters' }] },
               html: WebAnswers.clusterDiscarded(answer, back, t) };
    }
    if ((page === '/admin/pki/person' ||
         WebAnswers.one(fields, 'target') === 'person') &&
        answer.privateKeyPem) {
      const fromUser = WebAnswers.one(fields, 'from') === '/admin/users';
      return { title: t.text('consoleAnswers.once.personKey'),
               active: fromUser ? '/admin/users' : '/admin/pki',
               html: WebAnswers.personKey(answer, fields, back, t) };
    }
    return null;
  }

  // A `data:` link for a file the reader saves: markup, so no script.
  /**
   * A `data:` URI of text.
   *
   * @param mime - its type
   * @param text - the text
   * @returns the URI
   */
  static dataUriOf(mime: string, text: string): string {
    const bytes = new TextEncoder().encode(String(text));
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return 'data:' + mime + ';base64,' + btoa(binary);
  }

  /**
   * A button back to where the form was.
   *
   * @param href - where
   * @param label - what it says
   * @returns the HTML
   */
  static backButton(href: string, label: string): string {
    return kit.note('<a class="btn" href="' + kit.esc(href) + '">' +
                    kit.esc(label) + '</a>');
  }

  // THE WORDS OF THESE PAGES ARE TRANSLATED (#539 phase 5): each renderer
  // takes the translator as an optional last parameter, the default when
  // left out. A sentence carrying a link is split around it, the link drawn
  // here; what the server wrote (`message`, `what`, a refusal) is drawn as it
  // came, and a refusal stays English.
  /**
   * A reset password, reset link or app password, shown once, and what
   * else the reset did.
   *
   * @param result - the users action's answer
   * @param back - where the Back button returns to
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static credentialReset(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const who = result.username;
    const out = [];
    if (result.appPassword) {
      // AN APP PASSWORD (#101): shown once, and nothing else happened — no
      // sign-out and no RISC event, so this is the whole answer.
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): each section,
      // its heading inside; the Back link stays outside.
      return kit.frame('<h2>' +
        t.html('consoleAnswers.appPassword.heading',
               { name: result.name, who: who }) + '</h2>' +
        WebAnswers.secretBlock(result.appPassword, t) +
        kit.warn(t.html('consoleAnswers.appPassword.warn', {
          who: who,
          doors: (result.doorLabels || result.doors || []).join(', ') })) +
        kit.note(t.html('consoleAnswers.appPassword.caep'))) +
        kit.note('<a class="btn" href="' + kit.esc(back) + '">' +
                 t.html('consoleAnswers.backTo', { label: who }) + '</a>');
    }
    if (result.password) {
      out.push(kit.frame('<h2>' +
        t.html('consoleAnswers.reset.passwordHeading', { who: who }) +
        '</h2>' +
        WebAnswers.secretBlock(result.password, t) +
        kit.warn(t.html('consoleAnswers.reset.passwordWarn') + (
          result.forcedChange
            ? t.html('consoleAnswers.reset.forced', { who: who })
            : t.html('consoleAnswers.reset.notForced')))));
    }
    if (result.mailError) {
      // A FAILURE, and failures stay English (#539).
      out.push(kit.warn('<strong>The link was NOT mailed:</strong> ' +
        kit.esc(result.mailError) + ' It is shown below instead.'));
    }
    if (result.resetUrl) {
      out.push(kit.frame('<h2>' +
        t.html('consoleAnswers.reset.linkHeading', { who: who }) +
        '</h2>' + WebAnswers.secretBlock(result.resetUrl, t) +
        kit.warn(t.html('consoleAnswers.reset.linkWarn', {
          who: who,
          until: result.expiresAt || t.text('consoleAnswers.itExpires') }) +
          (result.passwordRevoked
            ? t.html('consoleAnswers.reset.revoked')
            : t.html('consoleAnswers.reset.noPassword')))));
    }
    out.push(kit.frame('<h2>' + t.html('consoleAnswers.reset.elseHeading') +
      '</h2>' +
      kit.note(kit.esc(result.message || '')) +
      kit.note(t.html('consoleAnswers.reset.signals') + ' <a ' +
      'href="/admin/caep">CAEP</a>' + t.html('consoleAnswers.and') +
      '<a href="/admin/risc">RISC</a>' +
      t.html('consoleAnswers.reset.signalsAfter'))));
    out.push(kit.note('<a class="btn" href="' + kit.esc(back) + '">' +
                      t.html('consoleAnswers.backTo', { label: who }) +
                      '</a>'));
    return out.join('');
  }

  // A VALUE SHOWN ONCE, WITH A COPY BUTTON (#1068): a generated password,
  // an activation or reset link, an app password. It is drawn big and
  // monospaced as before, and `WebKit.copyButton()` sits under it, which
  // `ConsoleRuntime.draw()` reveals and wires on every page, these
  // included. Selecting the value by hand still works.
  /**
   * Draws a value shown once, with a Copy button under it.
   *
   * @param value - the secret
   * @param t - the translator
   * @returns the markup
   */
  static secretBlock(value: Json, t: Json): string {
    return '<div class="secret">' + kit.esc(value) + '</div>' +
      '<div class="formrow secret-copy">' + kit.copyButton(value, t) +
      '</div>';
  }

  /**
   * A person just created: the generated password or activation link
   * shown once, and the entry as it was written.
   *
   * @param result - the create's answer
   * @param env - `base`, for the activation link's absolute form
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static createdUser(result: Json, env: Json, t?: Json): string {
    t = t || kit.context().t;
    const base = String((env && env.base) || '');
    const secret = [];
    if (result.password) {
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): each section,
      // its heading inside; the closing links stay outside.
      secret.push(kit.frame('<h2>' +
        t.html('consoleAnswers.created.passwordHeading') +
        '</h2>' +
        WebAnswers.secretBlock(result.password, t) +
        kit.warn(t.html('consoleAnswers.created.passwordWarn',
                        { username: result.username }))));
    }
    if (result.mailedTo) {
      secret.push(kit.frame('<h2>' +
        t.html('consoleAnswers.created.mailedHeading') +
        '</h2>' +
        kit.note(t.html('consoleAnswers.created.mailed', {
          to: result.mailedTo,
          until: result.expiresAt || t.text('consoleAnswers.itExpires') }) +
          '<a href="/admin/mail/outbox">' +
          t.html('consoleAnswers.created.mailLink') + '</a>' +
          t.html('consoleAnswers.created.mailedAfter'))));
    }
    if (result.mailError) {
      // A FAILURE, and failures stay English (#539).
      secret.push(kit.warn('<strong>The activation link was NOT ' +
        'mailed:</strong> ' + kit.esc(result.mailError) + ' It is shown ' +
        'below instead.'));
    }
    if (result.activationUrl) {
      // ABSOLUTE: a link somebody is about to paste into a message. The
      // operation builds it (`activationLink`) on the address the server
      // would use; this console's own is the fallback.
      secret.push(kit.frame('<h2>' +
        t.html('consoleAnswers.created.linkHeading') +
        '</h2>' +
        WebAnswers.secretBlock(result.activationLink ||
                               base + result.activationUrl, t) +
        kit.warn(t.html('consoleAnswers.created.linkWarn', {
          until: result.expiresAt ||
            t.text('consoleAnswers.itExpires') }))));
    }
    const attributes = (result.entry && result.entry.attributes) || {};
    return (result.credentialError
        // A FAILURE, and failures stay English (#539).
        ? kit.warn('<strong>The person was created and the credential was ' +
                   'NOT set.</strong> ' + kit.esc(result.credentialError) +
                   ' The name is taken now, by this entry — so set a ' +
                   'credential on it rather than creating them again.')
        : '<div class="ok">' +
          t.html('consoleAnswers.created.exists', { dn: result.dn }) +
          '</div>') +
      secret.join('') +
      kit.frame('<h2>' + t.html('consoleAnswers.created.writtenHeading') +
      '</h2>' +
      kit.note(kit.esc(result.message)) +
      '<table><tr><th>' + t.html('consoleAnswers.attribute') + '</th><th>' +
      t.html('consoleAnswers.value') + '</th></tr>' +
      Object.keys(attributes).sort().map(function (name) {
        // THE TWO VERIFIERS ARE NAMED AND NOT PRINTED: a scrypt hash is not
        // the value, but it is what a sign-in is checked against, and this
        // page's subject is what an operator just typed.
        if (name === 'userpassword' || name === 'stsactivationtoken') {
          return '<tr><td><code>' + kit.esc(name) + '</code></td><td ' +
            'class="state-none">' + t.html('consoleAnswers.created.hashSet') +
            '</td></tr>';
        }
        // MASKED WHERE THE REALM MASKS IT (ASVS 5.0.0 14.2.6), as on the
        // person's own page.
        const values = [].concat(attributes[name] || []);
        return '<tr><td><code>' + kit.esc(name) + '</code></td><td>' +
          WebMask.cell(name, values, kit.esc(values.join(', ')),
                       { entry: String(result.dn || ''), t: t,
                         separator: ', ' }) +
          '</td></tr>';
      }).join('') +
      '</table>' +
      kit.note(t.html('consoleAnswers.created.entry') +
      '<a href="/admin/ldap/directory">' +
      t.html('consoleAnswers.created.directoryPage') + '</a>' +
      t.html('consoleAnswers.created.entryAfter'))) +
      '<div class="formrow"><a href="' + kit.esc('/admin/users' +
        kit.queryWith({ user: result.username }, {})) +
      '">' + t.html('consoleAnswers.created.theirRow') + '</a></div>' +
      kit.note('<a href="/admin/users/new">' +
      t.html('consoleAnswers.created.another') + '</a> &middot; <a ' +
      'href="/admin/ldap/directory">' +
      t.html('consoleAnswers.created.everyEntry') + '</a> ' +
      '&middot; <a href="/admin/users">' +
      t.html('consoleAnswers.created.backToUsers') + '</a>' +
      t.html('consoleAnswers.created.remember'));
  }

  /**
   * A new realm's bootstrap administrator's password, shown once.
   *
   * @param result - the realm create's answer
   * @param env - `realmRoot`, the service's own root
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static realmCreated(result: Json, env: Json, t?: Json): string {
    t = t || kit.context().t;
    const back = '/admin/realms' + kit.queryWith({ realm: result.realm }, {});
    const realmUrl = String((env && env.realmRoot) || '') +
                     String(result.prefix || '') + '/admin';
    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16).
    return kit.frame('<h2>' + t.html('consoleAnswers.realm.heading',
                                     { realm: result.realm }) +
      '</h2><table class="key"><tr>' +
      '<th>' + t.html('consoleAnswers.username') + '</th><td><code>' +
      kit.esc(result.username) + '</code></td></tr></table>' +
      WebAnswers.secretBlock(result.password, t) +
      kit.warn(t.html('consoleAnswers.realm.warn',
                      { realm: result.realm }))) +
      kit.note('<a class="btn" href="' + kit.esc(back) + '">' +
               t.html('consoleAnswers.realm.back') + '</a> &middot; <a ' +
               'href="' + kit.esc(realmUrl) + '">' +
               t.html('consoleAnswers.realm.console') + '</a>');
  }

  /**
   * A keytab, made or rotated, shown once with what it holds.
   *
   * @param result - the Kerberos principals action's answer
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static keytab(result: Json, t?: Json): string {
    t = t || kit.context().t;
    // A PERSON'S KEYTAB (#59) is made again from a password, and this one
    // came from a password the administrator just set — which the page says
    // above everything else.
    const person = !!result.username;
    return kit.warn(t.html('consoleAnswers.keytab.once') +
        (person
          ? t.html('consoleAnswers.keytab.oncePerson')
          : t.html('consoleAnswers.keytab.onceService'))) +
      (person
        ? kit.warn(t.html('consoleAnswers.keytab.changed', {
            username: result.username,
            how: result.generated ? 'generated' : 'typed' }))
        : '') +
      kit.note(kit.esc(result.message)) +
      '<table class="key"><tr><th>' + t.html('consoleAnswers.principal') +
      '</th><td><code>' +
      kit.esc(result.principal) + '</code></td></tr><tr><th>kvno</th><td>' +
      kit.esc(String(result.kvno)) + '</td></tr>' +
      ((result.keytabKvnos || []).length > 1
        ? '<tr><th>' + t.html('consoleAnswers.keytab.versions') +
          '</th><td>' +
          t.html('consoleAnswers.keytab.versionsText',
                 { kvnos: result.keytabKvnos.join(', ') }) + '</td></tr>'
        : '') +
      '<tr><th>' + t.html('consoleAnswers.keytab.enctypes') + '</th><td>' +
      (result.etypes || []).map(function (e) {
        return '<code>' + kit.esc(String(e)) + '</code>';
      }).join(' ') + '</td></tr></table>' +
      '<p><a class="btn" download="' + kit.esc(result.keytabFilename) +
      '" href="data:application/octet-stream;base64,' +
      kit.esc(result.keytab) + '">' +
      t.html('consoleAnswers.keytab.save', { file: result.keytabFilename }) +
      '</a></p>' +
      kit.note(t.html('consoleAnswers.keytab.terminal',
                      { file: result.keytabFilename })) +
      '<textarea readonly rows="6" name="keytab-base64">' +
      kit.esc(result.keytab) + '</textarea>' +
      kit.note(person
        ? '<a href="' + kit.esc('/admin/users' +
            kit.queryWith({ user: result.username }, {})) + '">' +
          t.html('consoleAnswers.backTo', { label: result.username }) + '</a>'
        : '<a href="/admin/kerberos/principals">' +
          t.html('consoleAnswers.keytab.backToPrincipals') + '</a>');
  }

  /**
   * An ACME External Account Binding key and its certbot line, once.
   *
   * @param result - `create-eab`'s answer
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static pivAnswer(result: Json, action: string, back: string,
                   t?: Json): string {
    t = t || kit.context().t;
    const area = function (name: string, value: unknown): string {
      return '<textarea readonly rows="10" name="' + name + '">' +
        kit.esc(value) + '</textarea>';
    };
    const body = action === 'recover-key'
      ? kit.warn(t.html('consoleAnswers.piv.keyWarn')) +
        kit.frame('<h2>' + t.html('consoleAnswers.piv.privateKey') +
                  '</h2>' + area('private-key', result.privateKeyPem)) +
        kit.frame('<h2>' + t.html('consoleAnswers.piv.certificate') +
                  '</h2>' + area('certificate', result.certificatePem))
      : '<p>' + kit.esc(result.message || '') + '</p>' +
        kit.frame('<h2>' + t.html('consoleAnswers.piv.certificate') +
                  '</h2>' + area('certificate', result.certificatePem) +
                  '<p class="note">' + t.html('consoleAnswers.piv.import') +
                  '</p>');
    return body + '<p class="links"><a href="' + kit.esc(back) + '">' +
      t.html('consoleAnswers.back') + '</a></p>';
  }

  /**
   * An SSH user certificate issued by an administrator (#2071), once: the
   * line, and the ML-DSA one beside it where the realm issues one.
   *
   * @param result - `issue-ssh`'s answer
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static sshCertificate(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const area = function (name: string, value: unknown): string {
      return '<textarea readonly rows="6" name="' + name + '">' +
        kit.esc(value) + '</textarea>';
    };
    return '<p>' + kit.esc(result.message || '') + '</p>' +
      kit.frame('<h2>' + t.html('consoleAnswers.ssh.certificate') +
                '</h2>' + area('ssh-certificate', result.certificate) +
                '<div class="formrow secret-copy">' +
                kit.copyButton(result.certificate, t) + '</div>' +
                '<p class="note">' + t.html('consoleAnswers.ssh.install') +
                '</p>') +
      (result.pqcCertificate
        ? kit.frame('<h2>' + t.html('consoleAnswers.ssh.pqc') + '</h2>' +
                    area('ssh-pqc-certificate', result.pqcCertificate))
        : '') +
      '<p class="links"><a href="' + kit.esc(back) + '">' +
      t.html('consoleAnswers.back') + '</a></p>';
  }

  static eabKey(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const code = function (value) {
      return '<code>' + kit.esc(value) + '</code>';
    };
    return kit.warn(t.html('consoleAnswers.eab.warn')) +
      '<table class="kv"><tr><th>' + t.html('consoleAnswers.eab.for') +
      '</th><td>' + code(result.targetUri) +
      '</td></tr><tr><th>' + t.html('consoleAnswers.eab.directory') +
      '</th><td>' + code(result.directory) +
      '</td></tr><tr><th>' + t.html('consoleAnswers.eab.kid') + '</th><td>' +
      code(result.kid) +
      '</td></tr><tr><th>' + t.html('consoleAnswers.eab.hmac') + '</th><td>' +
      code(result.hmacKey) + '</td></tr><tr><th>MAC</th><td>' +
      code(result.alg) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.eab.unusedUntil') + '</th><td>' +
      kit.esc(result.expiresAt) + '</td></tr></table>' +
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16).
      kit.frame('<h2>certbot</h2><pre>' + kit.esc(result.certbot) +
                '</pre>') +
      '<p class="links"><a href="' + kit.esc(back) + '">' +
      t.html('consoleAnswers.back') + '</a> · ' +
      '<a href="/admin/cert-issuance#cert-acme-eab">' +
      t.html('consoleAnswers.eab.backToAcme') +
      '</a></p>';
  }

  /**
   * A SCEP challenge password, once.
   *
   * @param result - the challenge's answer
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static scepChallenge(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const code = function (value) {
      return '<code>' + kit.esc(value) + '</code>';
    };
    return kit.warn(t.html('consoleAnswers.scep.warn', {
        uri: result.entryUri, profile: result.profile })) +
      '<table class="kv"><tr><th>' + t.html('consoleAnswers.scep.challenge') +
      '</th><td>' +
      code(result.challenge) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.scep.expires') + '</th><td>' +
      kit.esc(result.expiresAt) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.scep.url') + '</th><td>' +
      code(result.url) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.scep.plainUrl') + '</th><td>' +
      code(result.plainUrl) + '</td></tr></table>' +
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16).
      kit.frame('<h3>' +
      t.html('consoleAnswers.scep.withSscep') + '</h3><pre>' +
      kit.esc(result.hint) + '</pre>') +
      '<p class="links"><a href="' + kit.esc(back) + '">' +
      t.html('consoleAnswers.back') + '</a></p>';
  }

  /**
   * A generated DID key pair's private half, once.
   *
   * @param answer - `generate-did-key`'s answer
   * @param fields - the form's fields
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static didKey(answer: Json, fields: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const identifier = String((answer.application &&
                               answer.application.identifier) ||
                              WebAnswers.one(fields, 'application'));
    const jwk = JSON.stringify(answer.privateJwk, null, 2);
    const file = String(answer.kid || 'did-key').slice(0, 16);
    return kit.warn('<p>' + t.html('consoleAnswers.did.warn') +
      '</p><p><a class="btn" download="' +
      kit.esc(file) + '.jwk.json" href="' +
      kit.esc(WebAnswers.dataUriOf('application/json', jwk)) +
      '">' + t.html('consoleAnswers.did.downloadJwk') +
      '</a> <a class="btn" download="' + kit.esc(file) +
      '.pem" href="' + kit.esc(WebAnswers.dataUriOf(
        'application/x-pem-file', answer.privateKeyPem)) +
      '">' + t.html('consoleAnswers.did.downloadPem') + '</a></p>',
      t.text('consoleAnswers.privateKeyOnce')) +
      '<table><tr><th>DID</th><td><code>' + kit.esc(answer.did) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.did.method') +
      '</th><td><code>' +
      kit.esc(answer.verificationMethod) + '</code></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.algorithm') + '</th><td>' +
      kit.esc(answer.algorithm) +
      '</td></tr><tr><th>' + t.html('consoleAnswers.did.document') +
      '</th><td><a href="' +
      kit.esc(answer.documentUrl) + '"><code>' +
      kit.esc(answer.documentUrl) + '</code></a></td></tr></table>' +
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16).
      kit.frame('<h3>' + t.html('consoleAnswers.did.jwkHeading') +
      '</h3><textarea readonly rows="9" cols="80">' +
      kit.esc(jwk) + '</textarea>') +
      kit.frame('<h3>' + t.html('consoleAnswers.did.pemHeading') +
      '</h3><textarea readonly rows="6" ' +
      'cols="80">' + kit.esc(answer.privateKeyPem) + '</textarea>') +
      kit.note(t.html('consoleAnswers.did.how')) +
      WebAnswers.backButton(back, t.text('consoleAnswers.backTo',
                                         { label: identifier }));
  }

  /**
   * An issued RFC 8705 client certificate's three files, once.
   *
   * @param answer - `issue-tls-client-certificate`'s answer
   * @param fields - the form's fields
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static tlsClientCertificate(answer: Json, fields: Json,
                              back: string, t?: Json): string {
    t = t || kit.context().t;
    const files = answer.files;
    const cert = answer.certificate || {};
    // A person's certificate names them on the answer; an application's
    // names the entry. The how-note is the one that matches.
    const person = String(answer.user || '');
    const identifier = person ||
      String((answer.application && answer.application.identifier) ||
             WebAnswers.one(fields, 'application'));
    const link = function (file, href) {
      return '<a class="btn" download="' + kit.esc(file.name) + '" href="' +
        kit.esc(href) + '">' +
        t.html('consoleAnswers.tls.download', { file: file.name }) + '</a>';
    };
    return kit.warn('<p>' + t.html('consoleAnswers.tls.warn') + '</p><p>' +
      link(files.pkcs12, 'data:' + files.pkcs12.mime + ';base64,' +
                         files.pkcs12.base64) + ' ' +
      link(files.key, WebAnswers.dataUriOf(files.key.mime, files.key.text)) +
      ' ' +
      link(files.chain, WebAnswers.dataUriOf(files.chain.mime,
                                             files.chain.text)) +
      '</p>', t.text('consoleAnswers.privateKeyOnce')) +
      '<table><tr><th>' + t.html('consoleAnswers.tls.issuedTo') +
      '</th><td><code>' + kit.esc(cert.subject) +
      '</code><div class="sub">subjectAltName <code>' +
      kit.esc(cert.implicitName) + '</code></div></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.serial') + '</th><td><code>' +
      kit.esc(cert.serialHex) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.tls.thumbprint') +
      '</th><td><code>' +
      kit.esc(cert.thumbprint) + '</code></td></tr><tr><th>' +
      t.html('consoleAnswers.tls.key') + '</th><td>' +
      kit.esc(cert.keyAlg) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.tls.goodUntil') + '</th><td><code>' +
      kit.esc(cert.notAfter) + '</code></td></tr></table>' +
      kit.note(t.html(person ? 'consoleAnswers.tls.howPerson'
                            : 'consoleAnswers.tls.how', {
        client: identifier, name: String(cert.implicitName || person),
        chain: files.chain.name, key: files.key.name })) +
      WebAnswers.backButton(back, t.text('consoleAnswers.backTo',
                                         { label: identifier }));
  }

  /**
   * An issued message-signing certificate's three files, once (#521).
   *
   * @param answer - `issue-signing-certificate`'s answer, a person's or an
   *   application's
   * @param fields - the form's fields
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static signingCertificate(answer: Json, fields: Json,
                            back: string, t?: Json): string {
    t = t || kit.context().t;
    const files = answer.files;
    const cert = answer.certificate || {};
    const holder = String((answer.application &&
                           answer.application.identifier) ||
                          answer.user ||
                          WebAnswers.one(fields, 'application') ||
                          WebAnswers.one(fields, 'user'));
    const link = function (file, href) {
      return '<a class="btn" download="' + kit.esc(file.name) + '" href="' +
        kit.esc(href) + '">' +
        t.html('consoleAnswers.tls.download', { file: file.name }) + '</a>';
    };
    return kit.warn('<p>' + t.html('consoleAnswers.signing.warn') +
      '</p><p>' +
      link(files.pkcs12, 'data:' + files.pkcs12.mime + ';base64,' +
                         files.pkcs12.base64) + ' ' +
      link(files.key, WebAnswers.dataUriOf(files.key.mime, files.key.text)) +
      ' ' +
      link(files.chain, WebAnswers.dataUriOf(files.chain.mime,
                                             files.chain.text)) +
      '</p>', t.text('consoleAnswers.privateKeyOnce')) +
      '<table><tr><th>' + t.html('consoleAnswers.tls.issuedTo') +
      '</th><td><code>' + kit.esc(cert.subject) +
      '</code><div class="sub">subjectAltName <code>' +
      kit.esc(cert.implicitName) + '</code></div></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.serial') + '</th><td><code>' +
      kit.esc(cert.serialHex) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.tls.thumbprint') +
      '</th><td><code>' +
      kit.esc(cert.thumbprint) + '</code></td></tr><tr><th>' +
      t.html('consoleAnswers.tls.key') + '</th><td>' +
      kit.esc(cert.keyAlg) + '</td></tr><tr><th>' +
      t.html('consoleAnswers.tls.goodUntil') + '</th><td><code>' +
      kit.esc(cert.notAfter) + '</code></td></tr></table>' +
      kit.note(t.html('consoleAnswers.signing.how', {
        name: String(cert.implicitName || ''), chain: files.chain.name,
        key: files.key.name })) +
      WebAnswers.backButton(back, t.text('consoleAnswers.backTo',
                                         { label: holder }));
  }

  /**
   * A remote PEP's listener certificate and its private key, once.
   *
   * @param result - `issue-pep-certificate`'s answer
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static pepCertificate(result: Json, t?: Json): string {
    t = t || kit.context().t;
    return kit.note('<p>' + kit.esc(result.what) + '</p>') +
      '<table><tr><th>PEP</th><td><code>' + kit.esc(result.pep) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.realm') +
      '</th><td><code>' +
      kit.esc(result.realm) + '</code></td></tr><tr><th>' +
      t.html('consoleAnswers.serial') + '</th><td>' +
      '<code>' + kit.esc(result.serialHex) + '</code></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.pep.names') + '</th><td>' +
      kit.esc([].concat(result.dnsNames || [],
        result.ipAddresses || []).join(', ')) + '</td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.validUntil') + '</th><td>' +
      kit.esc(result.notAfter) +
      '</td></tr></table>' +
      kit.warn('<p>' + t.html('consoleAnswers.pep.warn') + '</p><pre>' +
        kit.esc(result.privateKeyPem) + '</pre>',
        t.text('consoleAnswers.privateKeyOnce')) +
      '<p>' + t.html('consoleAnswers.pep.chain') + '</p><pre>' +
      kit.esc(result.fullChainPem) + '</pre>' +
      '<p>' + t.html('consoleAnswers.pep.anchor') + '</p><pre>' +
      kit.esc(result.anchorPem) + '</pre>' +
      WebAnswers.backButton('/admin/xacml#xacml-tab-peps',
                            t.text('consoleAnswers.pep.back'));
  }

  /**
   * A remote PEP's RFC 7523 assertion key, certified from its own request
   * (#1827's follow-up, phase 3): the certificate and the environment. No
   * private key: this service never had it.
   *
   * @param result - `issue-pep-credential`'s answer
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static pepCredential(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const env = result.environment || {};
    const lines = ['PEP_NAME=' + String(env.PEP_NAME || result.pep || ''),
                   'PEP_CLIENT_ID=' + String(env.PEP_CLIENT_ID || ''),
                   'PEP_ASSERTION_KEY=' +
                   t.text('consoleAnswers.pepCredential.keyPath')].join('\n');
    const file = String(result.pep || 'pep') + '-assertion.crt';
    return kit.note('<p>' + kit.esc(result.what) + '</p>') +
      '<table><tr><th>PEP</th><td><code>' + kit.esc(result.pep) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.realm') +
      '</th><td><code>' + kit.esc(result.realm) + '</code></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.pepCredential.urn') +
      '</th><td><code>' + kit.esc(result.urn) + '</code></td></tr>' +
      '<tr><th>kid</th><td><code>' + kit.esc(result.kid) +
      '</code></td></tr><tr><th>' + t.html('consoleAnswers.serial') +
      '</th><td><code>' + kit.esc(result.serialHex) + '</code></td></tr>' +
      '<tr><th>' + t.html('consoleAnswers.validUntil') + '</th><td>' +
      kit.esc(result.notAfter) + '</td></tr></table>' +
      '<p>' + t.html('consoleAnswers.pepCredential.env') + '</p><pre>' +
      kit.esc(lines) + '</pre>' +
      '<p>' + t.html('consoleAnswers.pepCredential.chain') + '</p>' +
      '<p><a class="btn" download="' + kit.esc(file) + '" href="' +
      kit.esc('data:application/x-pem-file;base64,' +
              kit.base64Utf8(String(result.fullChainPem || ''))) + '">' +
      t.html('consoleAnswers.pepCredential.download') + '</a></p><pre>' +
      kit.esc(result.fullChainPem) + '</pre>' +
      WebAnswers.backButton(back || '/admin/xacml#xacml-tab-peps',
                            t.text('consoleAnswers.pep.back'));
  }

  /**
   * What a join discarded (#1760): the PEP's own proxy, settings and
   * listeners as one JSON file to save, with the answer's sentence.
   *
   * @param result - the add-pep-cluster-member answer
   * @param back - the page the form was on
   * @param t - the translator
   * @returns the page body
   */
  static clusterDiscarded(result: Json, back: string, t?: Json): string {
    t = t || kit.context().t;
    const file = String(result.pep || 'pep') + '-discarded.json';
    const text = JSON.stringify(result.discarded, null, 2) + '\n';
    return kit.note('<p>' + kit.esc(result.what) + '</p><p>' +
        t.html('consoleAnswers.cluster.discardedLead') + '</p>') +
      '<p><a class="btn" download="' + kit.esc(file) + '" href="' +
      kit.esc('data:application/json;base64,' + kit.base64Utf8(text)) +
      '">' + t.html('consoleAnswers.cluster.discardedDownload') + '</a></p>' +
      '<pre>' + kit.esc(text) + '</pre>' +
      WebAnswers.backButton(back, t.text('consoleAnswers.cluster.back'));
  }

  /**
   * A person's assertion signing key pair (RFC 7523 or RFC 7522), once.
   *
   * @param result - the PKI issue's answer, `target=person`
   * @param fields - the form's fields
   * @param back - the page the form was on
   * @param t - optional; the translator, the default when left out
   * @returns the HTML
   */
  static personKey(result: Json, fields: Json, back: string,
                   t?: Json): string {
    t = t || kit.context().t;
    const saml = result.purpose === 'saml';
    const message = String(result.why || result.message ||
                           t.text('consoleAnswers.done'));
    return kit.note(kit.esc(message).replace(/\*\*(.+?)\*\*/g,
                                             '<strong>$1</strong>')) +
      // NOT KEPT (#3036): the entry holds the public half only, so this is
      // the one showing there will ever be.
      kit.warn('<p>' + t.html('consoleAnswers.person.warn', {
          person: String(result.person) }) + '</p>' +
        (saml
          // THE RFC 7522 SHAPE: what the person signs is an <Assertion>.
          ? '<p>' + t.html('consoleAnswers.person.saml', {
              issuer: String(result.issuer),
              thumbprint: String(result.thumbprint) }) + '</p>'
          : '<p>' + t.html('consoleAnswers.person.jwt', {
              issuer: String(result.issuer), kid: String(result.kid),
              alg: String(result.jwsAlg) }) + '</p>') +
        '<pre>' + kit.esc(String(result.privateKeyPem)) + '</pre>' +
        '<p>' + t.html('consoleAnswers.person.certificate') + '</p>' +
        '<pre>' + kit.esc(String(result.certificatePem)) + '</pre>',
        t.text('consoleAnswers.privateKeyOnce')) +
      WebAnswers.backButton(back, WebAnswers.one(fields, 'identifier')
        ? t.text('consoleAnswers.backTo', {
            label: WebAnswers.one(fields, 'identifier').trim() })
        : t.text('consoleAnswers.back'));
  }
}

export = WebAnswers;
