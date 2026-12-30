// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_admin_policy.js
//
// ===========================================================================
// THE ACCESS-CONTROL POLICY DECIDES WHO ADMINISTERS AN AGENT (#3028).
//
// The real policy, PDP, doors and registers.
//
// 1. The rules: one fact changes and the answer changes. Every reason the
//    policy can give is reached, so a new one owes a row here.
// 2. The policy changes and the answer changes, with the facts the same.
// 3. A stored policy from before these rules does not switch them off, and
//    one that holds them decides alone.
// 4. Every operation of the management API and the user portal is a question
//    to the policy. With no policy deciding, each is refused, but for what an
//    administrator may still do, which only takes something away.
// 5. A surface that is not about agents keeps what it does with the policy
//    off.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const accessGate = require('../common/access_gate');
const accessPep = require('../xacml/xacml_access_pep');
const administration = require('../common/agent_administration');
const agents = require('../common/agents');
const config = require('../common/config');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const holds = require('../common/agent_holds');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const ldap = require('../ldap/ldap_server');
const links = require('../common/agent_evidence_mail');
const mail = require('../common/mail');
const templates = require('../xacml/xacml_templates');
const { gated } = require('./tools/agent_callers');
const TABLES = [
  require('../mgmt-api/agents_api'),
  require('../mgmt-api/agent_delegations_api'),
  require('../mgmt-api/agent_evidence_api'),
  require('../mgmt-api/agent_holds_api'),
  require('../mgmt-api/agent_hosts_api'),
  require('../mgmt-api/agent_risk_api'),
  require('../mgmt-api/agent_platforms_api'),
  require('../mgmt-api/agent_sessions_api'),
  require('../mgmt-api/agent_standing_api'),
  require('../mgmt-api/agent_continuations_api')
];
const PAGES = [
  require('../portal/portal_agent_approvals'),
  require('../portal/portal_agent_delegations'),
  require('../portal/portal_agent_evidence'),
  require('../portal/portal_agent_hosts'),
  require('../portal/portal_agent_sponsorships')
];

const log = require('bunyan').createLogger({ name: 'agent_admin_policy',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const { AgentAdministration } = administration;
const { XacmlAccessPep } = accessPep;
const ROOT = { name: 'the-admin', kind: 'person', administrator: true };
const ME = 'uid=x,o=t';
const YOU = 'uid=y,o=t';
const FRESH = { age: 5, limit: 300, classes: ['phr'] };
const NO_POLICY = 'STS-AGENT-0518';
const WRITE = 'STS-AGENT-0071';

function caller(standing, kind, more) {
  log.debug('Entering caller().');
  log.debug('Leaving caller().');
  return Object.assign({ standing: [].concat(standing), kind: kind,
    name: 'x', dn: ME, keys: [ME], door: 'admin-api' }, more || {});
}

const ADMIN = caller('administrator', 'person');
const SECURITY = caller('security-administrator', 'person');
const OWNER = caller('owner', 'person');
const READER = caller('owner-read', 'person');
const ONLOOKER = caller('none', 'person');
const OPEN = caller('open', 'nobody', { dn: '', keys: [] });
const REGISTRANT = caller('registrant', 'application',
  { door: 'registration', dn: '', keys: [] });
const PERSON = caller('person', 'person', { door: 'portal' });
// An Agent Supervisor (#3271), and one who asks where the role is not used.
// What they supervise is a relation to the object (#3523): `ask()` adds
// `supervisor` to the question for a caller marked `supervises`.
const WATCH = caller('person', 'person', { door: 'portal', supervises: true });
const WATCH_API = caller('none', 'person', { supervises: true });
// The standing the role was until #3523, which permits nothing now.
const STANDING_ONLY = caller(['person', 'supervisor'], 'person',
  { door: 'portal' });
const OWN = 'STS-AGENT-0880';
const within = (who) => Object.assign({}, who, { within: 'review' });

// An asker over a decision point that holds this policy, and the reasons it
// gave.
function asker(policy, builtIn) {
  log.debug('Entering asker().');
  const reasons = {};
  const pep = new XacmlAccessPep(XacmlAccessPep.defaultDeps());
  pep.accessPolicy = function () {
    return { policy: policy, name: 'test', builtIn: builtIn };
  };
  const one = new AgentAdministration(Object.assign(
    AgentAdministration.defaultDeps(), { check: function (question) {
      const answer = pep.decide(question);
      reasons[answer.reason || ''] = true;
      reasons.last = answer.reason || '';
      return answer;
    } }));
  const ask = function (kind, act, who, facts) {
    const asked = Object.assign({ kind: kind, id: '1',
      act: act, caller: who, relations: [], state: [] }, facts || {});
    if (who.supervises) {
      asked.relations = asked.relations.concat('supervisor');
    }
    const refused = one.decide(asked);
    return refused ? errorCodes.codeOf(refused) : 'Permit';
  };
  log.debug('Leaving asker().');
  return { ask: ask, reasons: reasons };
}

function build(answers) {
  log.debug('Entering build().');
  const built = templates.build('access-control', answers || {},
    { idBase: 'urn:sts:test:access-control' });
  log.debug('Leaving build().');
  return built.policy;
}

// Kind, act, caller, facts, answer, and the reason where two share an
// answer. A row and the one after it differ in the
// fact that decides.
const RULES = [
  ['agent', 'update', ADMIN, {}, 'Permit'],
  ['agent', 'update', ONLOOKER, {}, WRITE],
  ['agent', 'update', caller('administrator', 'agent'), {},
   'STS-AGENT-0004'],
  ['agent', 'suspend', caller('administrator', 'unreadable'), {},
   'STS-AGENT-0519'],
  ['agent-delegation', 'grant', caller('administrator', 'delegated'), {},
   'STS-AGENT-0521'],
  ['agent', 'update', OWNER, { relations: ['owner'],
    attributes: ['owner'] }, 'Permit'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['owner'] }, 'STS-AGENT-0064'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['sponsor'] }, 'STS-AGENT-0064'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['operators'] }, 'STS-AGENT-0064'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['purpose'] }, 'Permit'],
  ['agent', 'update', ADMIN, { relations: ['operator'],
    attributes: ['owner'] }, 'Permit'],
  ['agent', 'update', OWNER, {}, WRITE],
  ['agent', 'create', OWNER, { relations: ['owner'] }, WRITE],
  ['agent', 'read', caller('owner-read', 'person'),
   { relations: ['operator'] }, 'Permit'],
  ['agent', 'update', caller('owner-read', 'person'),
   { relations: ['operator'] }, WRITE],
  // The approval policy an agent names.
  ['agent', 'setApprovalPolicy', SECURITY, {}, 'Permit'],
  ['agent', 'setApprovalPolicy', ADMIN, {}, 'STS-AGENT-0514'],
  // What it counts as while nobody has assessed it, and its risk.
  ['agent', 'setUnassessedRisk', SECURITY, {}, 'Permit'],
  ['agent', 'setUnassessedRisk', ADMIN, {}, 'STS-AGENT-0514'],
  ['agent', 'setUnassessedRisk', OWNER, { relations: ['owner'] },
   'STS-AGENT-0514'],
  // Its KAIF authorization tier (#3625).
  ['agent', 'setAuthorizationTier', SECURITY, {}, 'Permit'],
  ['agent', 'setAuthorizationTier', ADMIN, {}, 'STS-AGENT-0514'],
  ['agent', 'setAuthorizationTier', OWNER, { relations: ['owner'] },
   'STS-AGENT-0514'],
  // What its requests must hold.
  ['agent', 'registerSchema', SECURITY, {}, 'Permit'],
  ['agent', 'registerSchema', ADMIN, {}, 'STS-AGENT-0514'],
  ['agent', 'registerSchema', OWNER, { relations: ['owner'] },
   'STS-AGENT-0514'],
  ['agent-risk', 'assess', ADMIN, {}, 'Permit'],
  ['agent-risk', 'assess', OWNER, { relations: ['owner'] }, WRITE],
  // Marking is Admin Write's, and taking the mark off is not.
  ['agent-risk', 'compromise', ADMIN, {}, 'Permit'],
  ['agent-risk', 'clearCompromise', SECURITY, {}, 'Permit'],
  ['agent-risk', 'clearCompromise', ADMIN, {}, 'STS-AGENT-0514'],
  ['agent-risk', 'clearCompromise', caller('administrator', 'agent'), {},
   'STS-AGENT-0540'],
  // A deputy, only while the owner cannot act.
  ['agent', 'update', OWNER, { relations: ['deputy'] }, WRITE],
  ['agent', 'update', OWNER, { relations: ['deputy'],
    state: ['owner-gone'] }, 'Permit'],
  ['agent', 'update', OWNER, { relations: ['deputy'],
    state: ['owner-disabled'], attributes: ['owner'] }, 'Permit'],
  ['agent', 'update', OWNER, { state: ['owner-gone'] }, WRITE],
  // Quarantine, and a shutdown drill.
  ['agent', 'update', OWNER, { relations: ['owner'],
    state: ['quarantined'] }, 'STS-AGENT-0700', 'quarantine'],
  ['agent', 'read', OWNER, { relations: ['owner'],
    state: ['quarantined'] }, 'Permit'],
  ['agent', 'releaseQuarantine', OWNER, { relations: ['owner'],
    state: ['quarantined'] }, 'STS-AGENT-0700'],
  ['agent', 'releaseQuarantine', ADMIN, { state: ['quarantined'] },
   'Permit'],
  ['agent', 'update', OWNER, { relations: ['owner'],
    attributes: ['forbiddenOperations'] }, 'Permit'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['forbiddenOperations'] }, 'STS-AGENT-0064',
   'operator-limits'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['operationClasses'] }, 'STS-AGENT-0064'],
  ['agent', 'runDrill', OWNER, { relations: ['owner'] }, 'Permit'],
  // Lifting a restriction is asked by its own name.
  ['agent', 'unrestrict', OWNER, { relations: ['owner'] }, 'Permit'],
  ['agent', 'unrestrict', OWNER, {}, WRITE],
  ['agent', 'runDrill', OWNER, { relations: ['operator'] },
   'STS-AGENT-0712', 'owner-only'],
  // A review is somebody else's, and how often is an administrator's.
  ['agent', 'review', ADMIN, {}, 'Permit'],
  ['agent', 'review', ADMIN, { relations: ['owner'] }, 'STS-AGENT-0720',
   'own-review'],
  ['agent', 'review', ADMIN, { relations: ['deputy'] }, 'STS-AGENT-0720'],
  ['agent', 'review', ADMIN, { relations: ['operator'] }, 'STS-AGENT-0720'],
  ['agent', 'review', OWNER, { relations: ['owner'] }, WRITE],
  ['agent', 'update', ADMIN, { attributes: ['review'] }, 'Permit'],
  ['agent', 'update', OWNER, { relations: ['owner'],
    attributes: ['review'] }, 'STS-AGENT-0712', 'review-interval'],
  ['agent', 'update', OWNER, { relations: ['owner'],
    attributes: ['pauseRules'] }, 'Permit'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['pauseRules'] }, 'STS-AGENT-0064', 'operator-limits'],
  ['agent', 'update', OWNER, { relations: ['operator'],
    attributes: ['pauseConditions'] }, 'STS-AGENT-0064'],
  // Sponsorship and accountability are one named person's.
  ['agent-sponsorship', 'accept', PERSON, { relations: ['offered'] },
   'Permit'],
  ['agent-sponsorship', 'accept', PERSON, {}, WRITE],
  ['agent-sponsorship', 'accept', ADMIN, { relations: ['offered'] },
   WRITE],
  ['agent-accountability', 'sign', PERSON, { relations: ['accountable'],
    signIn: FRESH }, 'Permit'],
  ['agent-accountability', 'sign', ADMIN, { signIn: FRESH },
   'STS-AGENT-0732',
   'not-accountable'],
  ['agent-accountability', 'sign', PERSON, { relations: ['accountable'],
    signIn: { age: 5, limit: 300, classes: [] } }, 'STS-AGENT-0728'],
  ['agent-accountability', 'sign', PERSON, { relations: ['accountable'],
    signIn: { age: 301, limit: 300, classes: ['phr'] } },
   'STS-AGENT-0728'],
  ['agent-accountability', 'read', PERSON, { relations: ['accountable'] },
   'Permit'],
  ['agent-accountability', 'read', PERSON, {}, 'STS-AGENT-0732'],
  // Admin Read reads every agent for a report, and does nothing else.
  ['agent', 'read', caller('administrator-read', 'person'), {}, 'Permit'],
  ['agent', 'read', ONLOOKER, {}, WRITE],
  ['agent', 'update', caller('administrator-read', 'person'), {}, WRITE],
  // A credential.
  ['agent', 'issueCredential', OWNER, { aspect: 'bind-credential',
    relations: ['owner'], state: ['client-owned'] }, 'Permit'],
  ['agent', 'issueCredential', OWNER, { aspect: 'bind-credential',
    relations: ['owner'] }, 'STS-AGENT-0370'],
  ['agent', 'issueCredential', OWNER, { aspect: 'bind-credential',
    relations: ['owner'], state: ['client-owned', 'client-protected'] },
   'STS-AGENT-0370'],
  ['agent', 'issueCredential', ADMIN, { aspect: 'bind-credential' },
   'Permit'],
  ['agent', 'issueCredential', ADMIN, { aspect: 'bind-credential',
    state: ['client-internal'] }, 'STS-AGENT-0371'],
  // The verifiable credential about an agent. `self` is the agent's own
  // credential; a token it holds for somebody is not that.
  ['agent-credential', 'issue', caller('none', 'agent'),
   { relations: ['self'] }, 'Permit'],
  ['agent-credential', 'issue', caller('none', 'agent'), {},
   'STS-AGENT-0521'],
  ['agent-credential', 'issue', caller('administrator', 'agent'), {},
   'STS-AGENT-0521'],
  ['agent-credential', 'issue', caller('none', 'delegated'),
   { relations: ['self'] }, 'STS-AGENT-0521'],
  ['agent-credential', 'revoke', caller('none', 'agent'),
   { relations: ['self'] }, 'STS-AGENT-0521'],
  ['agent', 'update', caller('none', 'agent'), { relations: ['self'] },
   'STS-AGENT-0004'],
  ['agent-credential', 'issue', READER, { relations: ['owner'] },
   'Permit'],
  ['agent-credential', 'issue', ONLOOKER, { relations: ['owner'] }, WRITE],
  ['agent-credential', 'issue', READER, { relations: ['operator'] },
   WRITE],
  ['agent-credential', 'issue', READER, {}, WRITE],
  ['agent-credential', 'issue', READER, { relations: ['deputy'],
    state: ['owner-gone'] }, 'Permit'],
  ['agent-credential', 'issue', READER, { relations: ['deputy'] }, WRITE],
  ['agent-credential', 'issue', ADMIN, {}, 'Permit'],
  // A person or a group an agent writes over SCIM or the management API.
  ['directory-person', 'update', caller('none', 'agent'), {}, 'Permit'],
  ['directory-group', 'delete', caller('none', 'agent'), {}, 'Permit'],
  ['directory-person', 'create', caller('none', 'agent'), {}, 'Permit'],
  ['directory-person', 'update', caller('none', 'agent'),
   { state: ['owner-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-person', 'delete', caller('none', 'agent'),
   { state: ['deputy-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-group', 'update', caller('none', 'agent'),
   { state: ['sponsor-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-group', 'create', caller('none', 'agent'),
   { state: ['operator-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-person', 'update', caller('none', 'unreadable'), {},
   'STS-AGENT-0519'],
  ['directory-group', 'update', caller('none', 'agent'),
   { state: ['approver-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-person', 'update', caller('none', 'agent'),
   { state: ['host-steward-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-application', 'update', caller('none', 'agent'), {}, 'Permit'],
  ['directory-application', 'update', caller('none', 'agent'),
   { state: ['owner-of-caller'] }, 'STS-AGENT-0680'],
  ['directory-application', 'delete', caller('none', 'agent'),
   { state: ['client-of-caller'] }, 'STS-AGENT-0681'],
  ['directory-application', 'update', caller('none', 'agent'),
   { state: ['client-of-parent'] }, 'STS-AGENT-0682'],
  ['directory-application', 'update', caller('none', 'unreadable'), {},
   'STS-AGENT-0519'],
  // A host.
  ['agent-platform', 'register', SECURITY, {}, 'Permit'],
  ['agent-platform', 'register', ADMIN, {}, 'STS-AGENT-0611'],
  ['agent-platform', 'suspend', OWNER, { relations: ['owner'] },
   'STS-AGENT-0611'],
  ['agent-platform', 'register', caller('security-administrator', 'agent'),
   {}, 'STS-AGENT-0521'],
  ['agent-platform', 'register', SECURITY, { aspect: 'answer-for-platform',
    state: ['sponsor-person', 'sponsor-stands'] }, 'Permit'],
  ['agent-platform', 'register', SECURITY, { aspect: 'answer-for-platform',
    state: ['sponsor-none', 'sponsor-stands'] }, 'STS-AGENT-0610',
   'platform-sponsor'],
  ['agent-platform', 'resume', SECURITY, { aspect: 'answer-for-platform',
    state: ['sponsor-person'] }, 'STS-AGENT-0610'],
  ['agent-host', 'create', ADMIN, {}, 'Permit'],
  ['agent-host', 'create', OPEN, {}, 'STS-AGENT-0246'],
  ['agent-host', 'delete', OPEN, {}, 'STS-AGENT-0247'],
  ['agent-host', 'update', OPEN, {}, 'STS-AGENT-0254'],
  ['agent-host', 'update', ADMIN, { aspect: 'set-owners',
    ownersAfter: [ME, YOU] }, 'Permit'],
  ['agent-host', 'update', ADMIN, { aspect: 'set-owners',
    ownersAfter: [ME] }, 'STS-AGENT-0252'],
  ['agent-host', 'update', ADMIN, { aspect: 'set-owners',
    ownersAfter: [] }, 'STS-AGENT-0253'],
  ['agent-host', 'update', PERSON, { relations: ['owner'],
    attributes: ['roles'] }, 'Permit'],
  ['agent-host', 'update', PERSON, { attributes: ['roles'] },
   'STS-AGENT-0248'],
  ['agent-host', 'update', PERSON, { relations: ['owner'],
    attributes: ['displayName'] }, 'STS-AGENT-0520'],
  ['agent-host', 'update', PERSON, { relations: ['owner'],
    attributes: ['standing'] }, 'STS-AGENT-0202'],
  ['agent-host', 'update', PERSON, { relations: ['operator'],
    attributes: ['owners'] }, 'STS-AGENT-0250'],
  ['agent-host', 'update', PERSON, { relations: ['operator'],
    attributes: ['operators'] }, 'STS-AGENT-0251'],
  ['agent-host', 'update', PERSON, { relations: ['operator'],
    attributes: ['roles'] }, 'STS-AGENT-0581'],
  // A hold.
  ['agent-hold', 'restore', ADMIN, {}, 'Permit'],
  ['agent-hold', 'restore', ADMIN, { relations: ['held-person'] },
   'STS-AGENT-0471'],
  ['agent-hold', 'place', ADMIN, { relations: ['held-person'] },
   'Permit'],
  ['agent-hold', 'restore', OWNER, { relations: ['operator'] }, 'Permit'],
  ['agent-hold', 'check', OWNER, { relations: ['operator'] }, WRITE],
  // A delegation, in the portal.
  ['agent-delegation', 'grant', PERSON, { depth: { asked: 2, limit: 2 } },
   'Permit'],
  ['agent-delegation', 'grant', PERSON, { depth: { asked: 3, limit: 2 } },
   'STS-AGENT-0770'],
  ['agent-delegation', 'grant', PERSON, { depth: { asked: 3, limit: 3 } },
   'Permit'],
  ['agent-delegation', 'grant', PERSON, {}, 'STS-AGENT-0770'],
  ['agent-delegation', 'grant', ADMIN, { depth: { asked: 3, limit: 2 } },
   'Permit'],
  ['agent-delegation', 'grant', caller('person', 'nobody',
    { door: 'portal' }), { depth: { asked: 1, limit: 2 } },
   'STS-AGENT-0410'],
  ['agent-delegation', 'revoke', PERSON, { relations: ['delegator'] },
   'Permit'],
  ['agent-delegation', 'revoke', PERSON, {}, 'STS-AGENT-0411'],
  ['agent-delegation', 'resume', PERSON, { relations: ['delegator'],
    state: ['suspended', 'suspended-in-portal', 'sponsor-stands'] },
   'Permit'],
  ['agent-delegation', 'resume', PERSON, { relations: ['delegator'],
    state: ['suspended', 'sponsor-stands'] }, 'STS-AGENT-0413'],
  ['agent-delegation', 'resume', PERSON, { relations: ['delegator'],
    state: ['suspended', 'suspended-in-portal'] }, 'STS-AGENT-0413'],
  // Evidence.
  ['agent-evidence', 'offer', ADMIN, { aspect: 'address',
    addressee: ['owner'] }, 'Permit'],
  ['agent-evidence', 'offer', ADMIN, { aspect: 'address',
    addressee: ['sponsor'] }, 'STS-AGENT-0263'],
  ['agent-evidence', 'offer', OWNER, { aspect: 'address',
    addressee: ['owner'] }, WRITE],
  ['agent-evidence', 'offer', OWNER, { aspect: 'address',
    relations: ['operator'], addressee: ['owner'] }, 'Permit'],
  ['agent-evidence', 'offer', ADMIN, { aspect: 'address' },
   'STS-AGENT-0263'],
  ['agent-evidence', 'read', PERSON, { aspect: ['answer-link', 'address'],
    relations: ['addressee'], addressee: ['administrator'] }, 'Permit'],
  ['agent-evidence', 'submit', PERSON, { aspect: ['answer-link', 'address'],
    relations: ['addressee'], addressee: ['operator'] }, 'Permit'],
  ['agent-evidence', 'submit', PERSON, { aspect: ['answer-link', 'address'],
    relations: ['addressee'] }, 'STS-AGENT-0263'],
  ['agent-evidence', 'submit', PERSON, { aspect: ['answer-link', 'address'],
    relations: ['owner'], addressee: ['owner'] }, 'STS-AGENT-0270'],
  ['agent-evidence', 'submit', ADMIN, { aspect: 'answer-link' },
   'STS-AGENT-0270'],
  ['agent-evidence', 'submit', PERSON, { relations: ['addressee'],
    addressee: ['owner'], state: ['quarantined'] }, WRITE, 'quarantine'],
  ['agent-evidence', 'submit', PERSON, { relations: ['addressee'],
    addressee: ['administrator'], state: ['quarantined'] }, 'Permit'],
  // An Agent Supervisor, on what is nobody's of theirs.
  ['agent', 'read', WATCH, {}, 'Permit'],
  ['agent', 'suspend', WATCH, {}, 'Permit'],
  ['agent', 'suspend', PERSON, {}, WRITE],
  ['agent', 'suspend', WATCH_API, {}, WRITE],
  // A supervisor of something else is not this agent's (#3523): the policy
  // is told the relation, and a standing alone is nothing.
  ['agent', 'suspend', STANDING_ONLY, {}, WRITE],
  ['agent', 'read', STANDING_ONLY, {}, WRITE],
  ['agent-hold', 'place', STANDING_ONLY, {}, WRITE],
  ['agent-delegation', 'suspend', STANDING_ONLY, {}, 'STS-AGENT-0411'],
  ['agent', 'suspend', caller('person', 'agent',
    { door: 'portal', supervises: true }), {}, 'STS-AGENT-0004'],
  ['agent', 'suspend', caller('person', 'delegated',
    { door: 'portal', supervises: true }), {}, 'STS-AGENT-0004'],
  ['agent', 'suspend', caller('person', 'person-elsewhere',
    { door: 'portal', supervises: true }), {}, WRITE],
  ['agent', 'resume', WATCH, {}, 'Permit'],
  ['agent', 'quarantine', WATCH, {}, 'Permit'],
  ['agent', 'releaseQuarantine', WATCH, { state: ['quarantined'] },
   'Permit'],
  ['agent', 'suspend', WATCH, { state: ['quarantined'] }, 'Permit'],
  ['agent', 'review', WATCH, {}, 'Permit'],
  ['agent', 'restrict', WATCH, {}, WRITE],
  ['agent', 'restrict', within(WATCH), {}, 'Permit'],
  ['agent', 'revoke', WATCH, {}, WRITE],
  ['agent', 'revoke', within(WATCH), {}, 'Permit'],
  ['agent-delegation', 'revoke', WATCH, {}, 'STS-AGENT-0411'],
  ['agent-delegation', 'revoke', within(WATCH), {}, 'Permit'],
  ['agent-delegation', 'narrow', within(WATCH), {}, 'Permit'],
  ['agent-delegation', 'narrow', within(PERSON), {}, 'STS-AGENT-0411'],
  // Nothing else of an agent, and nothing over people.
  ['agent', 'create', WATCH, {}, WRITE],
  ['agent', 'update', WATCH, { attributes: ['owner'] }, WRITE],
  ['agent', 'update', WATCH, { attributes: ['review'] }, WRITE],
  ['agent', 'issueCredential', WATCH, {}, WRITE],
  ['agent', 'setApprovalPolicy', WATCH, {}, WRITE],
  ['agent', 'terminate', WATCH, {}, WRITE],
  ['agent-host', 'update', WATCH, {}, 'STS-AGENT-0248'],
  // A host's own supervisors (#3523): an administrator names them, and
  // nobody names themselves among those of a host they own or operate.
  ['agent-host', 'update', PERSON, { relations: ['owner'],
    attributes: ['supervisors'] }, 'STS-AGENT-0928', 'portal-supervisors'],
  ['agent-host', 'update', ADMIN, { attributes: ['supervisors'] },
   'Permit'],
  ['agent-host', 'update', ADMIN, { attributes: ['supervisors'],
    state: ['supervises-own-host'] }, 'STS-AGENT-0927',
   'own-host-supervisor'],
  ['agent-host', 'create', ADMIN, { attributes: ['supervisors'],
    state: ['supervises-own-host'] }, 'STS-AGENT-0927'],
  // A host's own operation classes (#3584): a Security Administrator's,
  // and never an operator's.
  ['agent-host', 'setOperationClasses', SECURITY, {}, 'Permit'],
  ['agent-host', 'setOperationClasses', ADMIN, {}, 'STS-AGENT-0514'],
  ['agent-host', 'update', PERSON, { relations: ['operator'],
    attributes: ['operationClasses'] }, 'STS-AGENT-1012'],
  ['agent-risk', 'compromise', WATCH, {}, WRITE],
  ['agent-standing', 'revoke', WATCH, {}, 'STS-AGENT-0206'],
  ['agent-platform', 'suspend', WATCH, {}, WRITE],
  // What is theirs they stop, and somebody else lets it go on.
  ['agent', 'quarantine', WATCH, { relations: ['sponsor'] }, 'Permit'],
  ['agent', 'resume', WATCH, { relations: ['sponsor'] }, OWN,
   'own-supervision'],
  ['agent', 'resume', WATCH, { relations: ['deputy'] }, OWN],
  // As its owner they may, as every owner may.
  ['agent', 'resume', WATCH, { relations: ['owner'] }, 'Permit'],
  ['agent', 'resume', PERSON, { relations: ['owner'] }, 'Permit'],
  ['agent', 'releaseQuarantine', WATCH, { relations: ['owner'],
    state: ['quarantined'] }, OWN],
  ['agent', 'releaseQuarantine', WATCH, { relations: ['operator'],
    state: ['quarantined'] }, OWN],
  ['agent', 'releaseQuarantine', WATCH, { relations: ['sponsor'],
    state: ['quarantined'] }, OWN],
  ['agent', 'review', WATCH, { relations: ['sponsor'] }, OWN],
  ['agent', 'review', WATCH, { relations: ['owner'] }, OWN],
  ['agent-hold', 'place', WATCH, {}, 'Permit'],
  ['agent-hold', 'place', PERSON, {}, WRITE],
  ['agent-hold', 'restore', WATCH, {}, 'Permit'],
  ['agent-hold', 'place', WATCH, { relations: ['held-person'] }, 'Permit'],
  ['agent-hold', 'restore', WATCH, { relations: ['held-person'] }, OWN],
  ['agent-delegation', 'suspend', WATCH, {}, 'Permit'],
  ['agent-delegation', 'resume', WATCH,
   { state: ['suspended', 'sponsor-stands'] }, 'Permit'],
  ['agent-delegation', 'resume', WATCH, { state: ['suspended'] },
   'STS-AGENT-0413'],
  // The person who made it paused it themselves.
  ['agent-delegation', 'resume', WATCH, { state: ['suspended',
    'suspended-in-portal', 'sponsor-stands'] }, 'STS-AGENT-0413'],
  ['agent-delegation', 'resume', WATCH, { relations: ['delegator'],
    state: ['suspended', 'sponsor-stands'] }, 'STS-AGENT-0413'],
  // An approval, and what repeats.
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    state: ['pending'], approval: 'webauthn', signIn: FRESH }, 'Permit'],
  ['agent-approval', 'approve', PERSON, { state: ['pending'],
    approval: 'webauthn', signIn: FRESH }, 'STS-AGENT-0499'],
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    approval: 'webauthn', signIn: FRESH }, 'STS-AGENT-0499'],
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    state: ['pending'], approval: 'webauthn',
    signIn: { age: 5, limit: 300, classes: [] } }, 'STS-AGENT-0503'],
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    state: ['pending'], approval: 'ciba',
    signIn: { age: 5, limit: 300, classes: [] } }, 'Permit'],
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    state: ['pending'], approval: 'ciba',
    signIn: { age: 301, limit: 300, classes: [] } }, 'STS-AGENT-0503'],
  ['agent-approval', 'approve', PERSON, { relations: ['approver'],
    state: ['pending'], approval: 'ciba',
    signIn: { age: null, limit: 300, classes: [] } }, 'STS-AGENT-0503'],
  ['agent-approval', 'approve', caller('person', 'agent',
    { door: 'portal' }), { relations: ['approver'], state: ['pending'],
    approval: 'ciba', signIn: FRESH }, 'STS-AGENT-0504'],
  ['agent-approval', 'approve', ADMIN, { relations: ['approver'],
    state: ['pending'], approval: 'ciba', signIn: FRESH },
   'STS-AGENT-0499'],
  ['agent-approval', 'deny', PERSON, { relations: ['approver'],
    state: ['pending'] }, 'Permit'],
  ['agent-approval', 'withdraw', PERSON, { relations: ['approver'],
    state: ['approved'] }, 'Permit'],
  ['agent-approval', 'deny', PERSON, { relations: ['approver'],
    state: ['approved'] }, 'STS-AGENT-0499'],
  ['agent-approval', 'endSession', PERSON, { relations: ['approver'],
    state: ['session-of-request'] }, 'Permit'],
  ['agent-approval', 'endSession', PERSON, { relations: ['approver'] },
   'STS-AGENT-0499'],
  ['agent-standing', 'revoke', PERSON, { relations: ['giver'] },
   'Permit'],
  ['agent-standing', 'revoke', PERSON, {}, 'STS-AGENT-0206'],
  ['agent-standing', 'schedule', PERSON, { relations: ['giver'] }, WRITE],
  ['agent-standing', 'schedule', ADMIN, {}, 'Permit'],
  ['agent', 'register', REGISTRANT, { state: ['described-by-publisher'] },
   'Permit'],
  ['agent', 'register', REGISTRANT, { state: ['described-by-anyone'] },
   'STS-AGENT-0890', 'registrant'],
  ['agent', 'register', REGISTRANT, {}, 'STS-AGENT-0890'],
  ['agent', 'activate', REGISTRANT, { state: ['described-by-publisher'] },
   'STS-AGENT-0890'],
  ['agent', 'update', REGISTRANT, { state: ['described-by-publisher'] },
   'STS-AGENT-0890']
];

function rules(t) {
  log.debug('Entering rules().');
  t.log.info('=== 1. one fact at a time ===');
  const { ask, reasons } = asker(build(), true);
  RULES.forEach(function (row) {
    t.equal(ask(row[0], row[1], row[2], row[3]), row[4], '1. ' + row[0] +
      ' ' + row[1] + ' by ' + row[2].standing + '/' + row[2].kind + ' ' +
      JSON.stringify(row[3]) + ' → ' + row[4]);
    if (row[5]) {
      t.equal(reasons.last, row[5], '1. … because: ' + row[5]);
    }
  });
  const given = JSON.stringify(build()).match(
    /urn:sts:test:access-control:rule:agent-[a-z-]+/g) || [];
  const missed = Array.from(new Set(given)).map(function (id) {
    return id.replace(/^.*:rule:agent-/, '');
  }).filter(function (reason) {
    return reason !== 'administration' && !reasons[reason];
  });
  t.check(new Set(given).size > 20 && missed.length === 0,
    '1. every reason the policy gives was reached', missed.join(', '));
  // No list gives a supervisor what the role is not for.
  t.check(['update', 'create', 'terminate', 'issueCredential',
    'setApprovalPolicy'].every((act) => asker(build({
    supervisorAgentActions: act + ', read' }), true)
    .ask('agent', act, WATCH, {}) !== 'Permit'),
  '1. a longer list does not let a supervisor administer an agent');
  log.debug('Leaving rules().');
}

// The template's answer, and the row it turns over.
const CHANGES = [
  [{ permitAgentAdministration: 'no' }, 'agent', 'update', ADMIN, {}],
  [{ permitAgentAdministration: 'no' }, 'agent-approval', 'deny', PERSON,
   { relations: ['approver'], state: ['pending'] }],
  [{ permitOwnerAdministration: 'no' }, 'agent', 'update', OWNER,
   { relations: ['owner'] }],
  [{ ownerAgentActions: 'read' }, 'agent', 'update', OWNER,
   { relations: ['owner'] }],
  [{ ownerAgentActions: 'suspend' }, 'agent', 'read', READER,
   { relations: ['owner'] }],
  [{ ownerAgentHostActions: 'place' }, 'agent-hold', 'read', READER,
   { relations: ['owner'] }],
  [{ ownerAgentHostActions: 'read' }, 'agent-host', 'update', PERSON,
   { relations: ['owner'], attributes: ['roles'] }],
  [{ agentCredentialRelations: 'self' }, 'agent-credential', 'issue',
   READER, { relations: ['owner'] }],
  [{ agentRegistrants: 'none' }, 'agent', 'register', REGISTRANT,
   { state: ['described-by-publisher'] }],
  [{ agentCredentialRelations: 'owner' }, 'agent-credential', 'issue',
   caller('none', 'agent'), { relations: ['self'] }],
  [{ supervisorAgentActions: 'read' }, 'agent', 'suspend', WATCH, {}],
  [{ supervisorAgentActions: 'suspend' }, 'agent', 'restrict',
   within(WATCH), {}],
  [{ supervisorDelegationActions: 'none' }, 'agent-delegation', 'suspend',
   WATCH, {}],
  [{ supervisorHoldActions: 'place' }, 'agent-hold', 'restore', WATCH, {}]
];

const LOOSER = [
  [{ operatorProtectedAttributes: 'owner' }, 'agent', 'update', OWNER,
   { relations: ['operator'], attributes: ['operators'] }],
  [{ agentRegistrants: 'publisher, anyone' }, 'agent', 'register',
   REGISTRANT, { state: ['described-by-anyone'] }],
  [{ forbidLiftingOwnHold: 'no' }, 'agent-hold', 'restore', ADMIN,
   { relations: ['held-person'] }],
  [{ agentCredentialRelations: 'self, owner, operator' },
   'agent-credential', 'issue', READER, { relations: ['operator'] }]
];

function changed(t) {
  log.debug('Entering changed().');
  t.log.info('=== 2. the policy changes, and so does the answer ===');
  const now = asker(build(), true).ask;
  CHANGES.concat(LOOSER).forEach(function (row, at) {
    const [answers, kind, act, who, facts] = row;
    const looser = at >= CHANGES.length;
    const before = now(kind, act, who, facts);
    const after = asker(build(answers), true).ask(kind, act, who, facts);
    t.check((before === 'Permit') === !looser &&
      (after === 'Permit') === looser, '2. ' + JSON.stringify(answers) +
      ' changes ' + kind + ' ' + act, before + ' then ' + after);
  });

  t.log.info('=== 3. a stored policy ===');
  // Without the rules, and without the first rule's exception for them.
  const kept = build();
  kept.rules = kept.rules.filter(function (rule) {
    return !/:rule:agent-/.test(rule.id);
  });
  const old = JSON.parse(JSON.stringify(kept)
    .replace(/"agent-administration"/g, '"no-such-resource"'));
  const own = { relations: ['held-person'] };
  t.check(old.rules.length < build().rules.length &&
    asker(old, true).ask('agent-hold', 'restore', ADMIN, own) ===
      'Permit',
  'fixture: a policy without these rules permits what they refuse');
  const beside = asker(old, false).ask;
  t.check(beside('agent-hold', 'restore', ADMIN, own) ===
    'STS-AGENT-0471' && beside('agent', 'update', caller('administrator',
    'agent'), {}) === 'STS-AGENT-0004' &&
    beside('agent', 'update', ONLOOKER, {}) === WRITE,
  '3. one from before these rules does not switch them off');
  t.equal(beside('agent', 'update', ADMIN, {}), 'Permit',
    '3. and an administrator is not locked out by it');
  const shut = Object.assign({}, old, { rules: [] });
  t.check(asker(shut, false).ask('agent', 'update', ADMIN, {}) !==
    'Permit', '3. both have to permit');
  t.equal(asker(build({ forbidLiftingOwnHold: 'no' }), false)
    .ask('agent-hold', 'restore', ADMIN, own), 'Permit',
  '3. one that holds them decides alone');
  log.debug('Leaving changed().');
}

// Who a caller is to an agent with a deputy, and what its owners are now.
function deputies(t) {
  log.debug('Entering deputies().');
  const state = {};
  let multi = false;
  const one = new AgentAdministration(Object.assign(
    AgentAdministration.defaultDeps(), {
      agents: function () {
        return { stewards: function () {
          return { owner: ['uid=a,o=t', 'uid=b,o=t'], operator: [],
                   deputy: [ME] };
        }, principal: function (dn) {
          if (state[dn] === 'unread') {
            throw new Error('the directory is down');
          }
          return state[dn] === 'gone' ? { kind: 'none', dn: '' } :
            { kind: 'person', dn: dn };
        } };
      },
      accounts: function () {
        return { disabledState: function (name) {
          return state[name];
        } };
      },
      cells: function () {
        return { isMulti: function () {
          return multi;
        } };
      } }));
  const { ask } = asker(build(), true);
  [['enabled', 'enabled', WRITE], ['disabled', 'enabled', WRITE],
   ['disabled', 'disabled', 'Permit'], ['gone', 'disabled', 'Permit'],
   ['gone', 'gone', 'Permit'], ['gone', 'unread', WRITE],
   ['disabled', 'unknown', WRITE]].forEach(function (row) {
    state['uid=a,o=t'] = row[0];
    state['uid=b,o=t'] = row[1];
    t.equal(ask('agent', 'update', OWNER,
      one.objectFacts(OWNER, 'agent', '1')), row[2],
    '1. a deputy, with owners ' + row[0] + ' and ' + row[1]);
  });
  multi = true;
  state['uid=a,o=t'] = 'gone';
  state['uid=b,o=t'] = 'gone';
  t.equal(ask('agent', 'update', OWNER, one.objectFacts(OWNER, 'agent', '1')),
    WRITE, '1. a deputy, with owners who may be in another cell');
  const unread = new AgentAdministration(Object.assign(
    AgentAdministration.defaultDeps(), { ownership: function () {
      return { identityOf: function () {
        return { dn: '', keys: [], groups: [], unreadable: true };
      } };
    } })).describe({ name: 'x', kind: 'person', realm: 'default',
    standing: ['administrator'] });
  t.equal(ask('agent', 'update', unread, {}), 'STS-AGENT-0519',
    '1. a caller whose groups cannot be read is refused');
  log.debug('Leaving deputies().');
}

function personOf(tag) {
  log.debug('Entering personOf(). ' + tag);
  const name = 'aap-' + tag + '-' + STAMP;
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Aap', sn: tag, mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  return { name: name, dn: String((made && made.dn) || '') };
}

// What the operations below act on.
async function world(t) {
  log.debug('Entering world().');
  const owner = personOf('owner');
  const other = personOf('other');
  const agent = agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'policy ' + STAMP }, ROOT);
  const id = agent.ok ? agent.agent.id : '';
  agents.act('activate', { id: id }, ROOT);
  // A host names its application (#3521); `run()` installs the register in
  // which each identifier is one.
  const host = hosts.create(ROOT, { displayName: 'policy ' + STAMP,
    owners: [owner.dn, other.dn], application: 'policy-' + STAMP });
  const hostId = host.ok ? host.host.id : '';
  const hold = await holds.place({ userId: other.dn, hostId: hostId,
    hosts: [{ id: hostId }] }, 'the-admin');
  const given = delegations.grant({ delegator: owner.dn,
    delegate: 'urn:uuid:' + id, sponsor: owner.dn, scopes: ['a.read'],
    heldScopes: ['a.read'], audiences: ['https://a.example'],
    expiresAt: '2099-01-01T00:00:00Z', operations: ['read'] });
  const bound = agents.act('issueCredential', { id: id, kind: 'spiffe',
    ref: 'spiffe://a.example/' + id }, ROOT);
  let token = '';
  const queue = mail.send;
  mail.send = function (req) {
    token = decodeURIComponent(String(req.links.link).split('#token=')[1]);
    return { ok: true };
  };
  try {
    links.offer({ agentId: id, addresseeDn: owner.dn }, 'the-admin');
  } finally {
    mail.send = queue;
  }
  t.check(agent.ok && host.ok && hold.ok && given.ok && bound.ok && !!token,
    'fixture: an agent, a host, a hold, a delegation and a link',
    JSON.stringify([agent, host, hold, given, bound]));
  log.debug('Leaving world().');
  return { owner: owner, other: other, agent: id, host: hostId,
           token: token, credential: bound.ok ?
             bound.agent.credentials[0].id : '',
           hold: hold.ok ? hold.hold.id : '',
           delegation: given.ok ? given.relationship.id : '' };
}

async function send(handler, action, body, who) {
  log.debug('Entering send(). ' + action);
  const out = { status: 0, code: '', text: '' };
  const res = { locals: { apiCaller: who,
    apiTokenClaims: { username: who.name } },
    status: function (code) {
      out.status = code;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      out.text = String(text);
      return res;
    } };
  await handler({ method: 'POST', query: {}, params: { action: action },
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body) }, res, function (e) {
    out.text = String((e && e.message) || e);
  });
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving send(). ' + out.status);
  return out;
}

// Every management operation that writes, by its path.
function operations() {
  log.debug('Entering operations().');
  const out = [];
  TABLES.forEach(function (table) {
    table.ROUTES.filter(function (row) {
      return row.method !== 'GET';
    }).forEach(function (row) {
      const at = String(row.route || row.path).replace('/admin-api/', '');
      const names = /:action$/.test(at) ? (at.indexOf('agents/') === 0 ?
        agents.ACTIONS : row.actions.map((one) => one.action)) : [''];
      names.forEach(function (name) {
        out.push({ path: at.replace(':action', name),
          action: name || at.split('/').pop(), handler: row.handler });
      });
    });
  });
  log.debug('Leaving operations(). ' + out.length);
  return out;
}

// What an administrator may still do with no policy deciding.
const RECOVERY = ['agents/suspend', 'agents/revoke',
  'agents/suspendCredential', 'agents/revokeCredential',
  'agent-delegations/suspend', 'agent-delegations/revoke',
  'agent-holds/place', 'agent-risk/compromise', 'agent-standing/revoke'];

async function doors(t, w) {
  log.debug('Entering doors().');
  t.log.info('=== 4. every operation is a question to the policy ===');
  const admin = gated({ name: personOf('admin').name, kind: 'person',
    realm: 'default', scopes: ['admin:write', 'admin:security'] });
  const body = { id: w.agent, agent: w.agent, score: 1, agentId: 'urn:uuid:' + w.agent,
    host: w.host, hostId: w.host, userId: w.other.dn, holdId: w.hold,
    delegationId: w.delegation, relationshipId: w.delegation,
    addresseeDn: w.owner.dn, owner: w.owner.name, sponsor: w.owner.name,
    delegator: w.owner.dn, delegate: 'urn:uuid:' + w.agent,
    scopes: ['a.read'], audiences: ['https://a.example'],
    audience: 'https://a.example', expiresAt: '2098-01-01T00:00:00Z',
    purpose: 'policy', displayName: 'policy', owners: [w.owner.dn],
    kind: 'spiffe', ref: 'spiffe://a.example/x', offerId: 'x', token: 'x',
    text: 'x', sessionId: 'x', policy: 'default', approvalPolicy: 'default',
    reason: 'policy' };
  const all = operations();
  t.check(all.length > 30, 'fixture: the operations', String(all.length));
  config.setOverride('xacml.enforceAccess', 'false');
  try {
    for (const one of all) {
      const said = await send(one.handler, one.action,
        /agent-delegations\/(?!grant)/.test(one.path) ?
          Object.assign({}, body, { id: w.delegation }) : body, admin);
      const kept = RECOVERY.indexOf(one.path) >= 0;
      t.check(kept ? said.code !== NO_POLICY :
        said.status === HttpStatus.FORBIDDEN && said.code === NO_POLICY,
      '4. with no policy, an administrator is ' + (kept ? 'not ' : '') +
        'refused ' + one.path, JSON.stringify(said));
      const them = await send(one.handler, one.action, body,
        gated({ name: w.owner.name, kind: 'person', realm: 'default',
          scopes: ['owner:write'] }));
      t.check(them.status === HttpStatus.FORBIDDEN &&
        them.code === NO_POLICY,
      '4. and the owner is refused ' + one.path, JSON.stringify(them));
    }
    await portals(t, w);
    elsewhere(t);
  } finally {
    config.clearOverride('xacml.enforceAccess');
  }
  t.check(accessGate.check({ resource: 'admin-console', action: 'view',
    subject: { name: 'x' } }).decision !== undefined,
  'fixture: the policy is back');
  log.debug('Leaving doors().');
}

async function portals(t, w) {
  log.debug('Entering portals().');
  const said = { status: 0, code: '' };
  const ctx = { BASE: '/account-api', PORTAL: '/portal',
    errorCodes: errorCodes,
    translatorFor: function () {
      return { text: String };
    },
    json: function (_res, status, out) {
      said.status = status;
      return out;
    },
    refuse: function (_res, status, code, errors) {
      said.status = status;
      said.code = code;
      return { ok: false, errors: errors };
    } };
  let asked = 0;
  for (const page of PAGES) {
    for (const op of page.accountOperations(ctx)) {
      const input = { query: { id: w.host },
        headers: { 'x-link-token': w.token },
        body: { id: /host/.test(op.path) ? w.host : w.delegation,
          action: 'revoke', roles: ['reader'], token: w.token,
          credential: w.credential, text: 'policy', expiresInDays: 1,
          delegate: 'urn:uuid:' + w.agent, agent: w.agent } };
      said.code = '';
      await op.handler(input, { locals: {} }, { username: w.owner.name,
        realm: 'default', clientId: 'sts-user-portal', delegated: false },
      input);
      asked += 1;
      t.check(said.code === NO_POLICY && said.status ===
        HttpStatus.FORBIDDEN, '4. the portal is refused ' + op.method + ' ' +
        op.path, JSON.stringify(said));
    }
  }
  t.check(asked >= 10, 'fixture: the portal\'s operations', String(asked));
  log.debug('Leaving portals().');
}

function elsewhere(t) {
  log.debug('Entering elsewhere().');
  t.log.info('=== 5. and nothing else changes ===');
  const other = accessGate.check({ resource: accessGate.RESOURCE.ADMIN,
    action: accessGate.ACTION.VIEW, subject: { name: 'x' } });
  t.check(other.allowed === true, '5. the console is not refused by a ' +
    'policy that is off', JSON.stringify(other));
  log.debug('Leaving elsewhere().');
}

async function run(t) {
  log.debug('Entering run().');
  rules(t);
  deputies(t);
  changed(t);
  const register = hosts.deps.applications;
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  try {
    await doors(t, await world(t));
  } finally {
    hosts.deps.applications = register;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_admin_policy',
  describe: 'who administers an agent is the access-control policy\'s ' +
    'decision, at every door (#3028)',
  run: run
};
