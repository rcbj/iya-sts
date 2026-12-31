// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_catalogs.js
//
// ===========================================================================
// NO AGENT STRING IS LEFT IN ENGLISH (#3028).
//
// `i18n_catalogs.js` holds that every catalog HAS a key, and
// `server_prose_catalogs.js` that a translation was made from today's
// English. Neither sees a "translation" that is the English copied, nor a
// page that draws an English literal and names no key at all: the first
// agent pages shipped both. So, for everything about agents:
//
//   A. No base catalog's message is its English message. What counts is
//      every message whose namespace or key says "agent", in the pages'
//      catalogs, the server's prose and the mail templates. A word a
//      language spells as English does is named in SAME, per language.
//   B. SAME has no entry nothing needs, so it cannot hide a later copy.
//   C. Every agent page of the portal and the console, drawn with a
//      translator that answers nothing and data that has no letter, has no
//      letter left in its text: a letter is an English literal. A new agent
//      page with no view here fails, rather than going unread.
//   D. Every form those console pages draw reaches one `/admin-api`
//      operation. `console_web_bundle.js` holds it for every page, drawn from
//      a realm that has no agent, where these draw no form: the acts of two
//      pages reached nothing (found by `protocol/sts_agent_risk_console.js`).
// ===========================================================================

const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');
const i18n = require('../common/i18n');
const MailTemplates = require('../common/mail_templates');
const ConsolePages = require('../admin-ui/web_pages');
const WebForms = require('../admin-ui/web_forms');
const PortalPages = require('../portal/web_portal_pages');

const log = require('bunyan').createLogger({ name: 'agent_catalogs',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const PROSE = path.join(ROOT, 'common', 'prose_locales');
const MAIL = path.join(ROOT, 'common', 'mail_locales');

const ABOUT = /agent/i;

// The English words a language writes the same way.
const SAME = {
  fr: ['Active', 'Agent', 'Agents', 'Agent / DN', 'Attestation',
       'Attestations', 'Description', 'Note', 'Notifications', 'Score',
       'Session', 'Transaction', 'agents',
       '{count, plural, one {# agent} other {# agents}}'],
  es: ['no', 'No', 'Roles'],
  fil: ['Agent', 'Agent / DN', 'Digest', 'Resource', 'Score', 'Session',
        'Sponsor'],
  sv: ['Agent', 'Agent (id)', 'Agent / DN', 'Id', 'Person', 'Risk',
       'Session', 'Sponsor', 'Status'],
  de: ['Agent', 'Agent / DN', 'Digest', 'Name', 'Person', 'Scopes',
       'Sponsor', 'Status']
};

// Names a specification gives, the same in every language (A2A 1.0).
const NAMES = ['Agent Card (JSON)', 'A2A Agent Cards'];

// What a page draws as an identifier in every language: the credential
// kinds the management API takes, and the name of the policy entry that
// decides an agent's standing approvals when it names none.
const IDENTIFIERS = ['oauth-client', 'certificate', 'spiffe',
  'workload', 'agent-approval', 'LOW', 'MEDIUM', 'HIGH', 'refuse',
  // Every tabbed page's own: `WebKit.tabbedPanels()` names its bar, and the
  // documentation link falls back to this when the catalog has no word.
  'Sections of this page', 'Documentation'];

// A view for each agent page, its data digits only.
const PAGING = { page: 1, pages: 3, per: 1, perPage: 1, total: 3,
                 firstRow: 1, lastRow: 1, param: 'page', noun: '' };
const HOST = { id: '1', displayName: '2', owners: ['3', '4'],
               operators: ['5'], roles: ['6'] };
const AGENT = {
  id: '1', displayName: '2', purpose: '3', description: '4', owner: '5',
  sponsor: '6', lifecycle: 'pending', effectiveLifecycle: 'pending',
  expiresAt: '7', createdBy: '8', createdAt: '9',
  lifecycleChange: { from: 'pending', to: 'active', actor: '1', at: '2',
                     reason: '3' },
  credentials: [{ id: '1', kind: 'spiffe', ref: '2', status: 'active',
                  usable: true, authority: false, rotatedFrom: '3' }],
  attestations: [{ id: '1', credentialId: '2', digest: '3',
                   presentedAt: '4', expiresAt: '5', fresh: true }],
  validFrom: '1', autonomyLevel: 'supervised', deputy: '2',
  operators: ['3'], sponsorOffer: { state: 'open', to: '4', at: '5' },
  forbiddenOperations: ['6'], forbiddenResources: ['7'],
  operationClasses: ['8'], pauseConditions: ['9'], pauseRules: ['1'],
  review: { everyDays: 2, due: '3', overdue: true,
            last: { at: '4', by: '5', answer: 'confirm' } },
  lastDrill: { state: 'restored', at: '6', by: '7', longestMs: 8 }
};
const DELEGATION = {
  id: '1', agent: '2', agentName: '3', status: 'active', scopes: ['4'],
  allows: ['14'], places: ['15'],
  audiences: ['5'], resources: ['6'], operations: ['7'], delegates: ['8'],
  depth: 1, approval: 'none', expiresAt: '9', notBefore: '', by: '1',
  byName: '2', mayResume: false,
  history: [{ at: '1', act: 'grant', from: '', to: 'active', yours: true },
            { at: '2', act: 'suspend', from: 'active', to: 'suspended',
              yours: false }]
};
const SUPERVISED = { kind: 'agent', id: '1', name: '2', state: 'suspended',
  by: '', at: '3', reason: '4', owner: '5', sponsor: '6', reviewDue: '7',
  seen: '8', purpose: '9' };
const PLATFORM = { id: '1', name: '2', profile: 'wag', issuer: '3',
  tenantClaim: '4', tenantValue: '5', jwks: '6', jwksUri: '', sponsor: '7',
  scopes: ['8'], audiences: ['9'], operations: ['15'], host: '10',
  firstUse: true,
  agentLimit: 11, delegationDays: 12, federation: '13', status: 'active',
  createdBy: '14' };
const LISTED = { kind: 'tasks', rows: [{ id: '1', at: '2', summary: '3' }],
                 paging: PAGING };
const TASK = { id: '1', state: 'pending', agentId: '2', relationshipId: '3',
  agents: ['2'],
  sessionId: '4', subject: '5', approval: 'webauthn', transactionId: '6',
  operation: '6', resource: '6', details: [{ name: '6', value: '6' }],
  payee: '7', amount: '8', currency: '13', scopes: ['9'],
  audiences: ['10'], risk: 'LOW', answeredBy: '', at: '11',
  expiresAt: '12' };
const STANDING = { id: '1', state: 'active', reason: 'risk', agentId: '2',
  operation: '3', resource: '4', chosenBy: '5', runs: 1, maxRuns: 2,
  at: '6', endsAt: '7', limits: [{ name: '8', value: '9',
                                   limit: 'exact' }] };
const RISK = { agentId: '1', level: '2', unassessed: false, compromised: true,
  assessmentId: '3', assessments: [{ id: '3', at: '4', score: 5, level: '2',
    source: '6', signals: ['7'], reason: '8', by: '9', sessionId: '',
    counts: true }] };
const ROW = { id: '1', delegator: 'urn:uuid:2', delegatorName: '3',
  delegate: 'urn:uuid:4', delegateName: '5', sponsor: '6',
  state: 'active', operations: ['7'], expiresAt: '8' };
const GRANTED = { id: '1', delegator: '2', delegate: 'urn:uuid:3',
  sponsor: '4', scopes: ['5'], audiences: ['6'], resources: ['7'],
  operations: ['8'], depth: 2, expiresAt: '9', notBefore: '10',
  delegates: ['urn:uuid:11'], approval: 'ciba', backupApproverGroup: '12',
  operationClasses: ['13'], status: 'suspended',
  history: ['grant', 'suspend', 'resume', 'revoke', 'complete', 'narrow',
    'sponsor'].map(function (act, i) {
    return { at: '1', act: act, from: '', to: '', actor: '2',
             through: ['portal', 'management', 'lifecycle'][i % 3],
             reason: i % 2 ? '3' : '' };
  }) };
const HOLD = { id: '1', userId: '2', hostId: '3', hostName: '4',
  status: 'held', actor: '5', standingApprovalIds: ['6'],
  mayRestore: false, events: ['place', 'restore'].map(function (action) {
    return { action: action, actor: '7', at: 8, reason: '9' };
  }) };
const VIEWS = {
  '/portal/agent-approvals': [{ kind: 'tasks', paging: PAGING,
    rows: [TASK, Object.assign({}, TASK, { state: 'approved' }),
           Object.assign({}, TASK, { payee: undefined })] },
    { kind: 'tasks', rows: [] }],
  '/portal/agent-notifications': [Object.assign({}, LISTED,
    { kind: 'notices' }), { kind: 'notices', rows: [] }],
  '/portal/agent-hosts': [
    { kind: 'hosts', rows: [{ id: '1', displayName: '2', role: 'both' }],
      paging: PAGING },
    { kind: 'hosts', rows: [] }],
  '/portal/agent-hosts/host': [
    { kind: 'host', host: null, role: '' },
    { kind: 'host', host: HOST, role: 'owner' },
    { kind: 'host', host: HOST, role: 'operator' },
    { kind: 'host', host: { id: '1' }, role: 'both' }],
  '/portal/agent-delegations': [
    { kind: 'delegations', rows: [DELEGATION], depthLimit: 2,
      paging: PAGING },
    { kind: 'delegations', rows: [], depthLimit: 2, offer: null,
      agents: [{ id: '1', name: '2', purpose: '3' }] },
    { kind: 'delegations', rows: [], depthLimit: 2,
      agents: [{ id: '1', name: '2', purpose: '3' }],
      offer: { agent: '4', name: '5', purpose: '6', sponsored: true,
        permissions: [true, false].map((held) => ({ name: '7',
          description: '8', descriptions: [], scopes: ['9'], at: ['10'],
          held: held })), through: ['11'], groups: ['12'],
        agents: [{ id: '14', name: '15', purpose: '16' }],
        operations: [['read', false], ['reversible', null],
          ['consequential', true]].map((one) => ({ name: '13',
          class: one[0], asks: one[1] })) } },
    { kind: 'delegations', rows: [], depthLimit: 1, agents: [],
      offer: { agent: '4', name: '5', purpose: '5', sponsored: false,
        permissions: [{ name: '7', description: '', descriptions: [],
          scopes: ['9'], at: ['10'], held: true }], through: [],
        agents: [], groups: [], operations: [] } },
    { kind: 'delegations', rows: [], depthLimit: 1, agents: [],
      offer: { agent: '4', name: '5', purpose: '', sponsored: false,
        permissions: [], through: [], agents: [], groups: [], operations: [] } },
    { kind: 'delegations', rows: [], depthLimit: 2 }],
  '/portal/agent-delegations/delegation': [
    { kind: 'delegation', delegation: DELEGATION, onward: [DELEGATION],
      onwardMore: true },
    { kind: 'delegation', delegation: DELEGATION, onward: [],
      approvedEachTime: ['1'] },
    { kind: 'delegation', delegation: Object.assign({}, DELEGATION,
      { status: 'suspended', mayResume: true }), onward: [] },
    { kind: 'delegation', delegation: Object.assign({}, DELEGATION,
      { status: 'suspended', scopes: [] }), onward: [] }],
  '/portal/agent-sponsorships': [
    { kind: 'sponsorships', rows: [{ id: '1', agent: '2', agentName: '3',
      purpose: '4', from: '5', at: '6' }], paging: PAGING,
    deputies: ['active', 'disabled', 'gone', 'unknown'].map(
      function (state) {
        return { agent: '1', agentName: '2', lifecycle: 'quarantined',
          owner: '3', ownerState: state };
      }), deputyPaging: PAGING },
    { kind: 'sponsorships', rows: [], deputies: [], accountable: true }],
  '/portal/agent-sponsorships/record': ['none', 'signed', 'changed',
    'unverifiable'].map(function (state) {
    return { kind: 'accountability', accountable: '1',
      record: { valid: state !== 'unverifiable', signer: '2', signedAt: '3' },
      check: { digest: '4', agents: 1, state: state },
      rules: { never: { operations: ['5'], resources: ['6'] },
               classes: ['7'] },
      rows: ['pending', 'active', 'restricted', 'suspended', 'quarantined',
        'revoked', 'terminated', 'expired'].map(function (life, i) {
        return { id: '1', name: '2', purpose: '3', state: life, owner: '4',
          deputy: '5', sponsor: '6', operators: ['7'], runsAs: ['8'],
          reach: [{ operations: ['9'], audiences: ['10'], resources: ['11'],
                    from: '12', approvers: ['13'] }], never: ['14'],
          pauseConditions: ['15'], pauseRules: ['16'],
          lastDrill: { at: '17' }, lastReview: { at: '18' },
          signed: i % 2 === 0 };
      }), paging: PAGING };
  }).concat([{ kind: 'accountability', record: null, check: null,
               rules: {}, rows: [] }]),
  '/portal/agent-supervision': ['quarantined', 'held', 'overdue',
    'suspended', 'found'].map(function (show) {
    return { kind: 'supervision', show: show, find: '1',
      waiting: ['quarantined', 'held', 'overdue', 'suspended'].map(
        function (one) {
          return { show: one, count: 2 };
        }), paging: PAGING,
      rows: show === 'held' ? [true, false].map(function (may) {
        return { kind: 'hold', id: '1', name: '2', state: 'held', by: '3',
          at: '4', reason: '5', host: '6', hostName: '7', mayRestore: may };
      }) : [SUPERVISED] };
  }).concat([{ kind: 'supervision', show: 'suspended', find: '',
               waiting: [], rows: [], paging: PAGING }]),
  '/portal/agent-supervision/agent': [true, false].map(function (may) {
    return { kind: 'agent', agent: SUPERVISED, own: !may,
      may: { suspend: may, resume: may, quarantine: may,
             releaseQuarantine: may, review: may },
      delegations: [{ id: '1', delegator: '2', status: 'active',
        operations: ['3'], audiences: ['4'], seen: '5', maySuspend: may,
        mayResume: false },
      { id: '2', delegator: '3', status: 'suspended', operations: [],
        audiences: [], seen: '6', maySuspend: false, mayResume: may }],
      delegationsTotal: 2, hosts: [{ id: '1', name: '2', mayPlace: may }] };
  }).concat([{ kind: 'agent', agent: SUPERVISED, own: false,
               may: { review: true }, delegations: [], delegationsTotal: 201,
               hosts: [] }]),
  '/portal/agent-evidence': [
    { kind: 'evidence', agent: '1', agentName: '2', token: '3',
      credentials: [{ id: '4', ref: '5' }], expiresAt: '6' },
    { kind: 'evidence', submitted: true },
    { kind: 'evidence', refused: '7' }],
  '/admin/agents/new': [
    { createFields: [{ name: 'owner', required: true },
      { name: 'sponsor', required: true },
      { name: 'displayName', required: false },
      { name: 'purpose', required: false },
      { name: 'description', required: false },
      { name: 'operators', required: false },
      { name: 'deputy', required: false },
      { name: 'expiresAt', required: false }] }],
  '/admin/agent-hosts/new': [
    // `admin-core/create_forms.ts`'s agentHosts: an application, and no
    // client id box, since #3521.
    { createFields: [{ name: 'displayName', required: true },
      { name: 'owners', required: true },
      { name: 'application', required: true },
      { name: 'operators', required: false },
      { name: 'spiffeIds', required: false },
      { name: 'roles', required: false }] }],
  '/admin/agent-hosts': [
    { ok: true, hosts: [[1, 2], [0, 2], [0, 0]].map(function (one) {
      return Object.assign({ live: one[0], unique: one[1], clientId: '7' },
                           HOST);
    }), filter: { q: '1' }, paging: PAGING },
    { ok: true, hosts: [], filter: { q: '' }, paging: PAGING },
    { ok: false },
    { ok: true, host: Object.assign({ live: 1, unique: 2, clientId: '7',
      spiffeIds: ['8'] }, HOST), sessions: [{ id: '1', how: '2',
      openedAt: '3', usedAt: '4' }], sessionsPaging: PAGING,
    agents: [{ id: '1', displayName: '2', lifecycle: 'active' }],
    agentsPaging: PAGING },
    { ok: true, host: Object.assign({ live: 0, unique: 0 }, HOST),
      sessions: [], sessionsPaging: PAGING, agents: null,
      agentsPaging: null },
    { ok: true, host: Object.assign({ live: 0, unique: 0 }, HOST),
      sessions: [], sessionsPaging: PAGING, agents: [],
      agentsPaging: PAGING }],
  '/admin/agents': [
    { found: true, agent: AGENT, liveDelegations: [{ id: '1',
      delegator: '2', status: 'active', operations: ['3'],
      audiences: ['4'] }], sessions: [{ id: '1', delegationId: '2',
      audience: '3', openedAt: '4', expiresAt: '5', endedAt: '6',
      live: false }], hosts: [{ credential: '1', kind: 'oauth-client',
      ref: '2', hosts: [{ id: '3', displayName: '4' }] },
    { credential: '5', kind: 'oauth-client', ref: '6', hosts: [] },
    { credential: '7', kind: 'workload', ref: '8', hosts: [] }] },
    { found: true, agent: AGENT, hosts: [] },
    { found: true, agent: AGENT, hosts: null },
    { found: true, agent: Object.assign({}, AGENT,
      { credentials: [], attestations: [], sponsorOffer: null,
        lifecycle: 'quarantined', lastDrill: null, autonomyLevel: null,
        review: { everyDays: 0, due: null, overdue: false,
                  last: null } }) },
    { found: false },
    { agents: [AGENT], filter: { q: '1' }, perPage: 1,
      agentsPaging: PAGING },
    { agents: [] }],
  '/admin/agent-accountability': [
    { record: null, check: null, rows: [], paging: PAGING },
    { record: { valid: true, signer: '1', signedAt: '2' },
      check: { digest: '3', agents: 2, state: 'changed' }, paging: PAGING,
      rows: [true, false].map(function (signed) {
        return { id: '1', name: '2', state: 'active', owner: '3',
          deputy: '4', sponsor: '5', never: ['6'], pauseConditions: ['7'],
          pauseRules: ['8'], signed: signed,
          reach: [{ operations: ['9'], approvers: ['1'] }] };
      }) },
    { record: { valid: false }, rows: [] }],
  '/admin/agent-platforms': [
    { platforms: [PLATFORM, Object.assign({}, PLATFORM,
      { profile: 'id-jag', status: 'suspended', tenantClaim: '',
        tenantValue: '', firstUse: false })] },
    { platforms: [] },
    { platforms: [PLATFORM], query: { platform: '1' } },
    { platforms: [Object.assign({}, PLATFORM, { profile: 'id-jag',
      jwks: '', jwksUri: '6', status: 'suspended' })],
      query: { platform: '1' } },
    { platforms: [], query: { platform: '1' } }],
  '/admin/agent-delegations': [
    { relationships: ['active', 'suspended', 'expired', 'revoked'].map(
      function (state) {
        return Object.assign({}, ROW, { state: state });
      }), filter: { agent: '1', person: '2', state: '' }, more: true,
      paging: PAGING },
    { relationships: [], filter: {}, more: true },
    { relationship: Object.assign({}, GRANTED, { status: 'active' }),
      state: 'active', passesOn: { scopes: ['1'], operations: ['2'],
                                   audiences: ['3'], resources: ['4'] },
      chain: [Object.assign({}, ROW, { state: 'superseded' })],
      onward: [ROW], onwardTotal: 2,
      sessions: [true, false].map(function (live) {
        return { id: '1', audience: '2', openedAt: '3', expiresAt: '4',
                 live: live };
      }),
      waiting: [{ id: '1', operation: '2', resource: '3', at: '4',
                  expiresAt: '5' }],
      standing: ['active', 'ended', 'revoked'].map(function (state) {
        return { id: '1', state: state, operation: '2', resource: '3',
                 chosenBy: '4', runs: 1, maxRuns: 2, endsAt: '5' };
      }) },
    { relationship: GRANTED, state: 'suspended', passesOn: null,
      chain: null, onward: [], onwardTotal: 0, sessions: [], waiting: [],
      standing: [] }],
  '/admin/agent-holds': [
    { holds: [HOLD, Object.assign({}, HOLD, { mayRestore: true }),
              Object.assign({}, HOLD, { status: 'cleared',
                standingApprovalIds: null })], total: 3,
      filter: { agent: '1', delegation: '2', platform: '3', host: '4',
                person: '5', state: 'held' }, person: '6', paging: PAGING,
      hosts: [{ id: '1', displayName: '2', mayPlace: true }] },
    { holds: [], total: 0, filter: { agent: '1' }, person: '', hosts: [] },
    { holds: [], total: 0, filter: {}, person: '', hosts: [] }],
  '/admin/agent-standing': [
    { standing: ['active', 'revoked', 'ended'].map(function (state) {
      return Object.assign({}, STANDING, { state: state });
    }), paging: PAGING },
    { standing: [] }],
  '/admin/agent-continuations': [
    { continuations: ['live', 'ended', 'expired'].map(function (state) {
      return { id: '1', state: state, username: '2', client: '3',
        audience: '4', startedBy: { iss: '5', sub: '6' }, createdAt: '7',
        expiresAt: '8', steps: [false, true].map(function (revoked) {
          return { id: '9', after: '', client: '3', audience: '4',
            actor: { iss: '5', sub: '6' }, createdAt: '7',
            revoked: revoked };
        }) };
    }), next: '10' },
    { continuations: [], next: '' }],
  '/admin/agent-risk': [
    { risk: RISK },
    { risk: Object.assign({}, RISK, { compromised: false, unassessed: true,
      assessments: [] }) },
    { compromised: [{ agentId: '1', at: '2', source: '3', by: '4',
                      reason: '5' }] },
    { compromised: [] }]
};

// Every message about agents: { tag, name, en, text }.
function messages(tags) {
  log.debug("Entering messages().");
  const out = [];
  const add = function (tag, name, en, text) {
    if (ABOUT.test(name) && typeof text === 'string') {
      out.push({ tag: tag, name: name, en: en, text: text });
    }
  };
  tags.forEach(function (tag) {
    i18n.namespaces().forEach(function (ns) {
      const en = i18n.messagesOf(ns, 'en');
      const mine = i18n.messagesOf(ns, tag);
      Object.keys(en).forEach(function (key) {
        add(tag, ns + '.' + key, en[key], mine[key]);
      });
    });
    fs.readdirSync(PROSE).forEach(function (ns) {
      const read = function (name) {
        return JSON.parse(fs.readFileSync(path.join(PROSE, ns,
          name + '.json'), 'utf8'));
      };
      const en = read('en');
      const mine = read(tag);
      Object.keys(en).forEach(function (key) {
        add(tag, 'prose ' + ns + ' ' + key, en[key],
            mine[key] && mine[key].text);
      });
    });
    const mail = JSON.parse(fs.readFileSync(path.join(MAIL, tag + '.json'),
                                            'utf8')).templates;
    MailTemplates.BUILT_IN.forEach(function (one) {
      ['subject', 'text', 'html'].forEach(function (part) {
        add(tag, 'mail ' + one.id + ' ' + part, one[part],
            mail[one.id] && mail[one.id][part]);
      });
    });
  });
  log.debug("Leaving messages(). " + out.length);
  return out;
}

// The words a reader sees that no catalog gave: the text between the tags,
// and the attributes a browser shows or speaks.
function literals(html) {
  log.debug("Entering literals().");
  const shown = [];
  String(html).replace(
    /\s(?:title|placeholder|aria-label|alt)="([^"]*)"/g,
    function (whole, value) {
      shown.push(value);
      return whole;
    });
  String(html).replace(/<(script|style)\b[\s\S]*?<\/\1>/g, '')
    .split(/<[^>]*>/).forEach(function (piece) {
      shown.push(piece);
    });
  const out = shown.map(function (piece) {
    return piece.replace(/&[a-z0-9#]+;/gi, ' ').trim();
  }).filter(function (piece) {
    // A timestamp the pages type (`2001-07-01 00:00:00Z`, or with a T) is
    // no word, including one beside a count or an arrow. A name left
    // beside one still is.
    const words = piece.replace(
      /\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/g, ' ');
    return /\p{L}/u.test(words) && IDENTIFIERS.indexOf(piece) < 0;
  });
  log.debug("Leaving literals(). " + out.length);
  return out;
}

// A translator that has no words.
function silent() {
  log.debug("Entering silent().");
  const nothing = function () {
    return '';
  };
  log.debug("Leaving silent().");
  return { locale: '', html: nothing, text: nothing, date: nothing,
           number: nothing };
}

// What `/admin-api` answers, read in a process of its own: the operations need
// the composition root, which refuses to install in a process where an earlier
// test file has used one of its modules.
function operations() {
  log.debug("Entering operations().");
  const mark = '@operations@';
  const child = childProcess.spawnSync(process.execPath, ['-e',
    "require('./common/protocol_stack');" +
    "const all = require('./mgmt-api/admin_api').operationSummaries('all');" +
    "process.stdout.write('\\n" + mark + "' + JSON.stringify(all)," +
    'function () { process.exit(0); });'],
  { cwd: path.join(__dirname, '..'), encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024 });
  const at = String(child.stdout).lastIndexOf(mark);
  if (at < 0) {
    log.debug("Leaving operations(). The child gave none.");
    throw new Error('the operations could not be read: ' +
      String(child.stderr || child.error).slice(-600));
  }
  log.debug("Leaving operations().");
  return JSON.parse(String(child.stdout).slice(at + mark.length));
}

async function run(t) {
  log.debug("Entering run().");
  const index = JSON.parse(fs.readFileSync(path.join(ROOT, 'common',
    'locales', 'catalogs.json'), 'utf8'));
  const tags = index.catalogs.filter(function (c) {
    return c.tag !== 'en' && !c.base;
  }).map(function (c) {
    return c.tag;
  });

  // A.
  const all = messages(tags);
  const used = {};
  const copied = all.filter(function (one) {
    if (one.text !== one.en || NAMES.indexOf(one.en) >= 0) {
      return false;
    }
    if ((SAME[one.tag] || []).indexOf(one.en) >= 0) {
      used[one.tag + ' ' + one.en] = true;
      return false;
    }
    return true;
  });
  t.check(tags.length === 9 && ['prose ', 'mail ', 'consoleAgents.',
    'portalAgents.'].every(function (start) {
    return all.some(function (one) {
      return one.name.indexOf(start) === 0;
    });
  }), 'A. the agent messages of nine languages are read, in the pages\' ' +
    'catalogs, the prose and the mail', tags.length + ' ' + all.length);
  t.check(copied.length === 0, 'A. no agent message is its English copied',
    copied.slice(0, 40).map(function (one) {
      return one.tag + ' ' + one.name + ': ' + one.text.slice(0, 80);
    }).join('\n'));

  // B.
  const idle = [];
  Object.keys(SAME).forEach(function (tag) {
    SAME[tag].forEach(function (word) {
      if (!used[tag + ' ' + word]) {
        idle.push(tag + ' ' + word);
      }
    });
  });
  t.check(idle.length === 0, 'B. every word allowed to match its English ' +
    'does', idle.join(', '));

  // C.
  const forms = {};
  const drawn = [
    { pages: PortalPages.PAGES, render: function (at, view) {
      return PortalPages.render(at, view, { t: silent(), query: {} });
    } },
    { pages: ConsolePages.PAGES, render: function (at, view) {
      const page = ConsolePages.PAGES.filter(function (one) {
        return one.path === at;
      })[0];
      return page.render(view, { t: silent(), write: true,
                                 query: view.query || {},
                                 security: true });
    } }
  ];
  let seen = 0;
  drawn.forEach(function (surface) {
    surface.pages.map(function (page) {
      return page.path;
    }).filter(function (at) {
      return /^\/(admin|portal)\/agent/.test(at);
    }).forEach(function (at) {
      seen += 1;
      const views = VIEWS[at] || [];
      const found = [];
      views.forEach(function (view) {
        const html = surface.render(at, view);
        if (!html) {
          found.push('(nothing was drawn)');
        }
        literals(html).forEach(function (piece) {
          found.push(piece);
        });
        (String(html).match(/<form\b[\s\S]*?<\/form>/g) || [])
          .forEach(function (form) {
            const to = (/^<form\b[^>]*\baction="(\/admin\/[^"?]*)/
              .exec(form) || [])[1];
            if (to && /^<form\b[^>]*method="post"/.test(form)) {
              (form.match(/<[^>]*\bname="action"[^>]*>/g) || [''])
                .forEach(function (field) {
                  forms[to + ' ' + ((/\bvalue="([^"]*)"/.exec(field) ||
                    [])[1] || '')] = true;
                });
            }
          });
      });
      t.check(views.length > 0 && found.length === 0, 'C. ' + at +
        ' draws no word that is not a catalog\'s', views.length
        ? found.slice(0, 20).join(' | ') : 'no view here draws it');
    });
  });
  t.check(seen >= Object.keys(VIEWS).length, 'C. every agent page was found',
    String(seen));

  // D.
  const table = WebForms.table(operations());
  const lost = Object.keys(forms).filter(function (one) {
    const parts = one.split(' ');
    return !WebForms.resolve(table, parts[0], parts[1]);
  });
  t.check(Object.keys(forms).length > 20 && lost.length === 0,
    'D. every form of an agent page on the console reaches an operation',
    Object.keys(forms).length + ' forms; lost: ' + lost.join(', '));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'agent_catalogs',
  describe: 'every string about agents is translated in the nine ' +
            'languages, and no agent page draws an English literal (#3028)',
  // Each agent page's views, for `agent_console_fields.js`.
  VIEWS: VIEWS,
  run: run
};
