// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_finds.ts
//
// ---------------------------------------------------------------------------
// WHERE EACH KIND OF THING AN AGENT PAGE NAMES IS SEARCHED FOR (#3028): the
// `/admin-api` list it is found in, what a field is given of a row, and what
// the row is called. `web_agent_people.ts` says which field is of which kind;
// people, groups and applications by their entry are `web_answers.ts`'s.
//
// EVERY ONE IS AN OPERATION THAT WAS THERE FOR A PAGE OF ITS OWN, asked for
// five rows at a time, and its own access rule decides who may read it.
//
// A static utility class, on `web_kit.ts`'s terms: no state, no log.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import XacmlFields = require('./web_xacml_fields');

type Json = any;

interface Kind {
  path: string;
  // The member that has the rows, and the parameter that names a page.
  list: string;
  page?: string;
  // The kind and the noun of `consoleKit.find`'s messages.
  word: string;
  noun: string;
  // Whether the value is an id, whose name is shown beside the box.
  named?: boolean;
  value(row: Json): unknown;
  label(row: Json): unknown;
}

// A row of an operation's list. What a field reads of it is checked against
// the operation's model when this is compiled.
type In<A, L extends string> =
  A extends { [K in L]?: (infer R)[] } ? R : never;
// One that answers one of its rows too has the list in one of its answers.
type Row<O extends keyof IyaApi.AdminOperations, L extends string> =
  Exclude<In<IyaApi.AdminAnswer<O>, L>, string>;
type Application = Row<'getApplications', 'applications'>;
type Platform = Row<'getAgentPlatforms', 'platforms'>;
type Operation = Row<'getAgentOperations', 'operations'>;
type Group = Row<'getGroups', 'groups'>;

const GROUP = { path: 'groups', list: 'groups', word: 'groups', noun: 'group',
                label: (row: Group) => row.cn };

const PLATFORM = { path: 'agent-platforms', named: true,
                   list: 'platforms',
                   word: 'platforms', noun: 'platform' };

const OPERATION = { path: 'agent-operations', list: 'operations',
                    word: 'operations', noun: 'operation' };

// How many of a kind are asked for to find the one with an id: the operations
// match a part of it, and a client's id can be a part of others'.
const NAMING_PER = 100;

const KINDS: Record<string, Kind> = {
  agents: { path: 'agents', list: 'agents', word: 'agents', noun: 'agent',
            named: true,
            value: (row: Row<'getAgents', 'agents'>) => row.id,
            label: (row: Row<'getAgents', 'agents'>) => row.displayName },
  delegations: { path: 'agent-delegations', list: 'relationships',
    word: 'delegations', noun: 'delegation', named: true,
    value: (row: Row<'getAgentDelegation', 'relationships'>) => row.id,
    label: (row: Row<'getAgentDelegation', 'relationships'>) =>
      (row.delegatorName || row.delegator) + ' → ' +
      (row.delegateName || row.delegate) + ' (' + row.state + ')' },
  platforms: Object.assign({ value: (row: Platform) => row.id,
    label: (row: Platform) => row.name + ' (' + row.issuer + ')' }, PLATFORM),
  // A platform by the issuer its workloads' assertions name.
  issuers: Object.assign({ value: (row: Platform) => row.issuer,
    label: (row: Platform) => row.name }, PLATFORM),
  hosts: { path: 'agent-hosts', list: 'hosts', word: 'hosts', noun: 'host',
           named: true,
           value: (row: Row<'getAgentHosts', 'hosts'>) => row.id,
           label: (row: Row<'getAgentHosts', 'hosts'>) => row.displayName },
  // An application by its identifier: an OAuth client, or an audience.
  applications: { path: 'applications', list: 'applications',
    word: 'applications', noun: 'application', named: true,
    value: (row: Application) => row.identifier,
    label: (row: Application) => row.name && row.name !== row.identifier
      ? row.name : '' },
  // A group by its entry, and as a policy compares it.
  groups: Object.assign({ value: (row: Group) => row.dn }, GROUP),
  groupkeys: Object.assign({ value: (row: Group) =>
    XacmlFields.normal(row.dn) }, GROUP),
  // And by the name a setting compares: with a comma it would be two there.
  groupnames: Object.assign({ value: (row: Group) =>
    String(row.cn || '').indexOf(',') < 0 ? row.cn : '' }, GROUP,
  { label: () => '' }),
  // A person by username.
  usernames: { path: 'users', list: 'users', word: 'people', noun: 'person',
    value: (row: Row<'getUsers', 'users'>) => row.key,
    label: (row: Row<'getUsers', 'users'>) => row.name &&
      row.name !== row.key ? row.name : '' },
  devices: { path: 'devices', list: 'devices', word: 'devices',
             noun: 'device', named: true,
             value: (row: Row<'getDevices', 'devices'>) => row.id,
             label: (row: Row<'getDevices', 'devices'>) => row.label },
  roles: { path: 'roles', list: 'shownRoles', page: 'rolesPage',
           word: 'roles', noun: 'role',
           value: (row: Row<'getRoles', 'shownRoles'>) => row.name,
           label: (row: Row<'getRoles', 'shownRoles'>) => row.description },
  spiffe: { path: 'spiffe/entries', list: 'entries', word: 'spiffe',
            noun: 'spiffe',
            value: (row: Row<'getSpiffeEntries', 'entries'>) => row.spiffeId,
            label: (row: Row<'getSpiffeEntries', 'entries'>) => row.hint },
  policies: { path: 'xacml/policies', list: 'policies', word: 'policies',
              noun: 'policy',
              value: (row: Row<'getXacmlPolicies', 'policies'>) => row.name,
              label: (row: Row<'getXacmlPolicies', 'policies'>) =>
                row.description },
  operations: Object.assign({ value: (row: Operation) => row.operation,
    label: (row: Operation) => row.class }, OPERATION),
  // The operation with its class, as an agent's own list has it. An agent
  // can only be stricter than the realm, so one without a class is offered
  // with the strictest.
  classes: Object.assign({ value: (row: Operation) => row.operation + '=' +
    (row.class || 'consequential'), label: () => '' }, OPERATION),
  federations: { path: 'federation', list: 'relationships',
    word: 'federations', noun: 'federation', named: true,
    value: (row: Row<'getFederationRelationships', 'relationships'>) =>
      row.id,
    label: (row: Row<'getFederationRelationships', 'relationships'>) =>
      row.name }
};

/**
 * The searches of the agent pages that are not for people.
 */
class AgentFinds {
  /**
   * A kind.
   *
   * @param kind - its name
   * @returns its row, or null for one that is not searched for here
   */
  static of(kind: string): Kind | null {
    return Object.prototype.hasOwnProperty.call(KINDS, kind) ? KINDS[kind]
                                                             : null;
  }

  /**
   * The names of the kinds.
   *
   * @returns them all
   */
  static kinds(): string[] {
    return Object.keys(KINDS);
  }

  /**
   * The address of one page of a search.
   *
   * @param kind - the kind
   * @param asked - `query` and `page`
   * @returns the `/admin-api` path and query
   */
  static path(kind: string, asked: Json): string {
    const row = KINDS[kind];
    const params = new URLSearchParams();
    if (asked.query) {
      params.append('q', asked.query);
    }
    params.append('per', String(WebKit.FIND_PER_PAGE));
    params.append(row.page || 'page', String(asked.page || 1));
    return '/admin-api/' + row.path + '?' + params.toString();
  }

  /**
   * A search's results, as `WebKit.fieldSearchOf()` draws them.
   *
   * @param kind - the kind; one with no list here has no results
   * @param asked - `query`
   * @param answer - the operation's JSON, or null when it failed
   * @returns `{ kind, which, query, page, pages, matched, rows, failed }`
   */
  static found(kind: string, asked: Json, answer: Json): Json {
    const of = AgentFinds.of(kind);
    const ok = !of || (!!answer && Array.isArray(answer[of.list]));
    const paging = (ok && answer && answer.paging) || (ok && answer) || {};
    const seen = new Set<string>();
    const rows: Json[] = !ok || !of ? [] : answer[of.list].map(
      (row: Json): Json => ({ value: String(of.value(row) || ''),
                              label: String(of.label(row) || ''),
                              named: true }))
      // Two entries can have one SPIFFE ID, and two platforms one issuer.
      .filter((row: Json) => !!row.value && !seen.has(row.value) &&
        !!seen.add(row.value));
    return { kind: kind, which: '', query: asked.query,
             page: Number(paging.page) || 1, pages: Number(paging.pages) || 1,
             matched: Number(paging.total !== undefined ? paging.total
               : paging.matched) || (ok && answer && Number(answer.matched)) ||
               rows.length,
             rows: rows, failed: !ok };
  }

  /**
   * Whether a kind's value is an id, which says nothing to a reader.
   *
   * @param kind - the kind
   * @returns true for one whose name is shown beside it
   */
  static named(kind: string): boolean {
    const of = AgentFinds.of(kind);
    return !!of && !!of.named;
  }

  /**
   * The address that finds what has an id.
   *
   * @param kind - the kind
   * @param value - the id
   * @returns the `/admin-api` path and query
   */
  static namingPath(kind: string, value: string): string {
    return '/admin-api/' + (AgentFinds.of(kind) as Kind).path + '?' +
      new URLSearchParams({ q: value, per: String(NAMING_PER) }).toString();
  }

  /**
   * What an id names, by the answer at `namingPath()`.
   *
   * @param kind - the kind
   * @param value - the id
   * @param answer - the operation's JSON, or null when it failed
   * @returns the name, '' for one that has no other; null where nothing has
   *   the id; undefined where that cannot be told
   */
  static nameIn(kind: string, value: string,
                answer: Json): string | null | undefined {
    const found = AgentFinds.found(kind, { query: value }, answer);
    const row = found.rows.find((one: Json) => one.value === value);
    return row ? row.label
      : found.failed || found.pages > 1 ? undefined : null;
  }
}

export = AgentFinds;
