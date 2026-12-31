// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_platforms.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENT PLATFORMS (#3028), drawn in the browser from `GET
// /admin-api/agent-platforms` (`mgmt-api/agent_platforms_api.ts`): the
// outside issuers whose agent assertions this realm redeems. `?platform=<id>`
// is one of them. The forms post to `/admin/agent-platforms` and so reach
// `POST /admin-api/agent-platforms/<action>`, and are drawn for a Security
// Administrator only: the API refuses anybody else.
//
// A static utility class, on `web_kit.ts`'s terms.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import AgentPeople = require('./web_agent_people');

type Json = any;

const PAGE = '/admin/agent-platforms';

const NS = 'consoleAgentPlatforms.';

/**
 * Draws Directory → Agents → Platforms from its view.
 */
class AgentPlatformsPage {
  /**
   * One act's form.
   *
   * @param id - the registration, or '' to register one
   * @param action - the act
   * @param fields - the HTML of its fields
   * @param button - the button's HTML label
   * @param danger - whether it is destructive
   * @returns the HTML
   */
  static form(id: string, action: string, fields: string, button: string,
              danger?: boolean): string {
    const esc = WebKit.esc;
    return '<form method="post" action="' + PAGE + '"' +
      (fields ? '' : ' class="inline"') + '>' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      (id ? '<input type="hidden" name="id" value="' + esc(id) + '">' : '') +
      fields + '<button type="submit"' +
      (danger ? ' class="danger"' : '') + '>' + button + '</button></form>';
  }

  /**
   * One labelled field.
   *
   * @param t - the translator
   * @param name - the field, which is also its message's key
   * @param control - the control's HTML, with the id `platforms-<name>`
   * @returns the HTML
   */
  static field(t: Json, name: string, control: string): string {
    return '<div class="formrow"><label for="platforms-' + name + '">' +
      t.html(NS + name) + '</label>' + control + '</div>';
  }

  /**
   * One labelled text input.
   *
   * @param t - the translator
   * @param name - the field
   * @param value - its value now
   * @param max - the maximum length
   * @param more - optional; other attributes of the box
   * @returns the HTML
   */
  static text(t: Json, name: string, value: unknown, max: number,
              more: string = ''): string {
    return AgentPlatformsPage.field(t, name, '<input type="text" ' +
      'id="platforms-' + name + '" name="' + name + '" size="48" ' +
      'maxlength="' + String(max) + '" value="' +
      WebKit.esc(String(value || '')) + '"' + more + '>');
  }

  /**
   * One labelled choice.
   *
   * @param t - the translator
   * @param name - the field
   * @param options - each value and its message's key
   * @param chosen - the value now
   * @returns the HTML
   */
  static choice(t: Json, name: string, options: string[][],
                chosen: unknown): string {
    return AgentPlatformsPage.field(t, name, '<select id="platforms-' +
      name + '" name="' + name + '">' + options.map(function (one): string {
        return '<option value="' + WebKit.esc(one[0]) + '"' +
          (one[0] === chosen ? ' selected' : '') + '>' +
          t.html(NS + one[1]) + '</option>';
      }).join('') + '</select>');
  }

  /**
   * The rules as they are written in their box: JSON, or what was typed.
   *
   * @param rules - the rules, or a draft's text
   * @returns the text
   */
  static rulesText(rules: unknown): string {
    return typeof rules === 'string' ? rules
      : Array.isArray(rules) && rules.length
        ? JSON.stringify(rules, null, 2) : '';
  }

  /**
   * Who may present an assertion, in the page's language.
   *
   * @param t - the translator
   * @param binding - the registration's
   * @returns the HTML
   */
  static bindingText(t: Json, binding: unknown): string {
    return t.html(NS + (binding === 'assertion' ? 'bindingAssertion'
      : binding === 'none' ? 'bindingNone' : 'bindingRequest'));
  }

  /**
   * The grant a registration is for, in the page's language.
   *
   * @param t - the translator
   * @param profile - `wag` or `id-jag`
   * @returns the HTML
   */
  static profileText(t: Json, profile: unknown): string {
    return t.html(NS + (profile === 'id-jag' ? 'profileIdJag'
                                             : 'profileWag'));
  }

  /**
   * Whether assertions are redeemed now, in the page's language.
   *
   * @param t - the translator
   * @param status - the registration's status
   * @returns the HTML
   */
  static statusText(t: Json, status: unknown): string {
    return t.html(NS + (status === 'active' ? 'active' : 'suspended'));
  }

  /**
   * The fields of a registration. What it IS (the grant, the issuer and the
   * tenant) is asked for once and not on a change. What this realm has is
   * searched for: the sponsor, the audiences, the host, the operations and
   * the federation relationship. After a search the form is drawn as it was
   * filled in.
   *
   * @param t - the translator
   * @param p - the registration, or null for a new one
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static fields(t: Json, p: Json, state?: Json): string {
    const page = AgentPlatformsPage;
    const s = state || {};
    const v = Object.assign({}, p, (s.drafts || {})[p ? 'update'
                                                      : 'register']);
    const list = (value: unknown): string =>
      ([] as unknown[]).concat(value as Json || []).join(' ');
    const find = (name: string): string => '<div class="fg">' +
      AgentPeople.cell(t, name, t.html(NS + name), v[name], PAGE, s.finds,
        name === 'sponsor' ? undefined : '') + '</div>';
    const wag = !p || p.profile === 'wag';
    const yes = String(v.firstUse) === 'true';
    const identity = p ? '' :
      page.field(t, 'profile', '<select id="platforms-profile" ' +
        'name="profile"><option value="wag">' + page.profileText(t, 'wag') +
        '</option><option value="id-jag"' +
        (v.profile === 'id-jag' ? ' selected' : '') + '>' +
        page.profileText(t, 'id-jag') + '</option></select>') +
      page.text(t, 'issuer', v.issuer, 1024) +
      page.text(t, 'tenantClaim', v.tenantClaim, 1024) +
      page.text(t, 'tenantValue', v.tenantValue, 1024);
    return AgentPeople.defaultButton(t.html(NS + (p ? 'update'
      : 'register'))) + page.text(t, 'name', v.name, 256,
        ' data-existing="issuers"') + identity +
      page.field(t, 'jwks', '<textarea id="platforms-jwks" name="jwks" ' +
        'rows="6" cols="64" maxlength="65536">' +
        WebKit.esc(String(v.jwks || '')) + '</textarea>') +
      page.text(t, 'jwksUri', v.jwksUri, 1024) +
      page.choice(t, 'issuerMetadata', [['false', 'no'], ['true', 'yes']],
        String(v.issuerMetadata) === 'true' ? 'true' : 'false') +
      // A new registration is offered the one a stolen assertion is useless
      // under. One that says nothing keeps what it has.
      page.choice(t, 'binding', [['assertion', 'bindingAssertion'],
        ['request', 'bindingRequest']].concat(
        wag ? [['none', 'bindingNone']] : []),
        v.binding || (p ? 'request' : 'assertion')) +
      page.text(t, 'scopes', list(v.scopes), 8192) +
      find('audiences') +
      (wag ? find('sponsor') + find('host') +
        page.field(t, 'rules', '<textarea id="platforms-rules" ' +
          'name="rules" rows="6" cols="64" maxlength="65536">' +
          WebKit.esc(page.rulesText(v.rules)) + '</textarea>') +
        WebKit.note(t.html(NS + 'rulesNote')) +
        page.field(t, 'firstUse', '<select id="platforms-firstUse" ' +
          'name="firstUse"><option value="false"' +
          (yes ? '' : ' selected') + '>' + t.html(NS + 'no') +
          '</option><option value="true"' + (yes ? ' selected' : '') +
          '>' + t.html(NS + 'yes') + '</option></select>') +
        find('operations') +
        page.text(t, 'agentLimit', v.agentLimit || '', 3) +
        page.text(t, 'delegationDays', v.delegationDays || '', 3) : '') +
      (!p || !wag ? find('federation') : '');
  }

  /**
   * Every registration, and the form that makes one.
   *
   * @param t - the translator
   * @param rows - the registrations
   * @param c - the render context
   * @param state - the page's state after a search
   * @param paging - optional; the answer's paging
   * @returns the HTML
   */
  static list(t: Json, rows: Json[], c: Json, state?: Json,
              paging?: Json): string {
    const esc = WebKit.esc;
    const page = AgentPlatformsPage;
    // A page at a time, the way the other tabs' lists are: the page row asks
    // the first page when its address asks none (`defaults` in
    // `web_pages.ts`), since the operation answers every registration to a
    // caller who asks no page.
    const pg = Object.assign({ pages: 1, param: 'page', noun: '' },
                             paging || {});
    const params: Json = pg.perPage ? { per: String(pg.perPage) } : {};
    if (c.query && c.query.q) {
      params.q = String(c.query.q);
    }
    const nav = WebKit.pageNavPair(PAGE, params, pg, t);
    const heads = ['name', 'profile', 'issuer', 'tenantValue', 'scopes',
      'audiences', 'firstUse', 'status'];
    const body = rows.map(function (p: Json): string {
      const href = PAGE + '?platform=' + encodeURIComponent(String(p.id));
      return '<tr><td><a href="' + esc(href) + '">' + esc(p.name) +
        '</a></td><td>' + page.profileText(t, p.profile) + '</td><td><code>' +
        esc(p.issuer) + '</code></td><td>' + (p.tenantValue ? '<code>' +
          esc(p.tenantClaim) + ' = ' + esc(p.tenantValue) + '</code>'
          : '—') + '</td><td>' + esc((p.scopes || []).join(' ')) +
        '</td><td>' + esc((p.audiences || []).join(' ')) + '</td><td>' +
        t.html(NS + (p.firstUse === true ? 'yes' : 'no')) + '</td><td>' +
        page.statusText(t, p.status) + '</td></tr>';
    }).join('');
    const table = '<div class="wide">' +
      '<table class="grid"><caption>' + t.html(NS + 'page') +
      '</caption><thead><tr>' + heads.map(function (name: string): string {
        return '<th>' + t.html(NS + name) + '</th>';
      }).join('') + '</tr></thead><tbody>' + (body || '<tr><td colspan="' +
        heads.length + '">' + t.html(NS + 'empty') + '</td></tr>') +
      '</tbody></table></div>';
    return WebKit.frame(nav.head + table + nav.foot) +
      (c.security ? WebKit.frame(page.form('',
      'register', page.fields(t, null, state), t.html(NS + 'register'))) : '');
  }

  /**
   * One registration, and its acts.
   *
   * @param t - the translator
   * @param p - the registration
   * @param c - the render context
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static detail(t: Json, p: Json, c: Json, state?: Json): string {
    const esc = WebKit.esc;
    const page = AgentPlatformsPage;
    const id = String(p.id || '');
    const row = function (name: string, value: string): string {
      return '<tr><th>' + t.html(NS + name) + '</th><td>' + (value || '—') +
        '</td></tr>';
    };
    const code = function (value: unknown): string {
      return value ? '<code>' + esc(String(value)) + '</code>' : '';
    };
    const wag = p.profile !== 'id-jag';
    const table = '<div class="wide"><table class="grid"><tbody>' +
      row('name', esc(p.name)) +
      row('profile', page.profileText(t, p.profile)) +
      row('issuer', code(p.issuer)) +
      row('tenantClaim', code(p.tenantClaim)) +
      row('tenantValue', code(p.tenantValue)) +
      (p.issuerMetadata === true ? row('issuerMetadata', t.html(NS + 'yes'))
        : row(p.jwksUri ? 'jwksUri' : 'jwks', code(p.jwksUri || p.jwks))) +
      row('binding', page.bindingText(t, p.binding)) +
      row('scopes', esc((p.scopes || []).join(' '))) +
      row('audiences', esc((p.audiences || []).join(' '))) +
      (wag ? row('sponsor', esc(p.sponsor)) + row('host', code(p.host)) +
        row('holds', '<a href="/admin/agent-holds?platform=' +
          esc(encodeURIComponent(id)) + '">' + t.html(NS + 'showHolds') +
          '</a>') +
        row('firstUse', t.html(NS + (p.firstUse === true ? 'yes' : 'no'))) +
        row('rules', p.rules && p.rules.length ? '<pre>' +
          esc(page.rulesText(p.rules)) + '</pre>' : '') +
        row('operations', esc((p.operations || []).join(' '))) +
        row('agentLimit', esc(String(p.agentLimit || ''))) +
        row('delegationDays', esc(String(p.delegationDays || '')))
        : row('federation', code(p.federation))) +
      row('status', page.statusText(t, p.status)) +
      row('createdBy', esc(p.createdBy)) + '</tbody></table></div>';
    const back = '<p><a href="' + PAGE + '">' +
      t.html('console.nav.agent-platforms') + '</a></p>';
    const acts = c.security ? WebKit.frame(page.form(id, 'update',
      page.fields(t, p, state), t.html(NS + 'update'))) + WebKit.frame(
      (p.status === 'active'
        ? page.form(id, 'suspend', '', t.html(NS + 'suspend'))
        : page.form(id, 'resume', '', t.html(NS + 'resume'))) +
      page.form(id, 'remove', '', t.html(NS + 'remove'), true)) : '';
    return WebKit.frame(back + table) + acts;
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-platforms`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const rows: Json[] = (view && view.platforms) || [];
    const lead = WebKit.note(t.html(NS + 'lead'));
    if (c.query && c.query.platform) {
      return lead + (rows.length ? AgentPlatformsPage.detail(t, rows[0], c,
                                                            view.state)
        : WebKit.note(t.html(NS + 'notFound')));
    }
    return lead + AgentPlatformsPage.list(t, rows, c, (view || {}).state,
                                          (view || {}).paging);
  }
}

export = AgentPlatformsPage;
