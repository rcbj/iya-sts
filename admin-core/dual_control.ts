// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control.ts
//
// ===========================================================================
// TWO-PERSON APPROVAL FOR HIGH-RISK ADMINISTRATOR ACTS (#2166, ASVS 5.0.0
// 2.3.5; rcbj's decision of 2026-11-24): built, and OFF by default behind
// `admin.dualControl`, a realm's own setting.
//
// With it on, the acts `HELD` names are not performed when the first
// administrator asks. `mgmt-api/admin_api.ts`'s POST wrapper — the one place
// every `/admin-api` write passes, after the gate and the request schema, and
// the place the static console's forms reach too — asks `heldRowFor()`, and
// for a held act `hold()` stores the operation and its validated body as a
// PENDING REQUEST and the wrapper answers 202 with its id. A second, DIFFERENT
// administrator holding the same authority approves it, and the stored
// operation runs then, through the same handler, as the requester's act; or
// refuses it; or the requester withdraws it; or it expires.
//
// THE TABLE IS THE ONE PLACE AN ACT IS MADE HIGH-RISK. A row names an
// `/admin-api` operation (its operationId) and, where only some bodies of it
// are high-risk, a predicate over the validated body. Adding an action is
// one row. `tests/dual_control.js` holds every row to an operation the
// management API declares, and that operation to a console page it mirrors.
//
// THE PATTERNS ARE #1180's (`authzen/authzen_access_request.ts`): a store
// declared per realm at module scope and persisted as minted rows (so no
// table and no schema change),
// the deadline applied at every read, a realm-scope cluster job as the only
// periodic work, every transition one audit row, and the instance built by
// the composition root through an `InstanceSlot`. The AuthZEN module itself
// is not generalised: its task, binding and callback semantics are the
// profile's, and a second reader of them would be a second answer to what an
// approval is.
//
// THE SINGLE-ADMINISTRATOR RULE: when fewer than two people could decide —
// the requester left out — the act PROCEEDS, and the audit row says nobody
// approved it (`STS-ADMIN-0976`). Refusing to turn the setting on instead
// would test the roster once, on the day it was turned on; a realm whose
// administrators later left (and a person can leave the admin group over
// LDAP, SCIM or a delete, none of which this holds) would have every held
// act held for ever, turning the control off included. So the rule chosen is
// the one that cannot lock a realm out, and the door a compromised lone
// administrator would use to get there, revoking the others, is a row of the
// table: a revoke that would leave fewer than two approvers is held itself.
// `/admin/mode` draws whether the control is in force (`state()`).
//
// DEVELOPMENT MODE ASKS NOBODY ELSE (#3670, rcbj 2026-12-30): with the
// setting on, a realm in development runs every held act on one
// administrator's word, audited as approved by nobody (`STS-ADMIN-1161`);
// `mode.asksSecondAdministrator()` is the question, asked of every realm
// the act touches (`asksSecondAdministrator()`). Product keeps the hold, and
// the single-administrator rule above is what lets a fresh configuration's
// one administrator act there; a realm other than the default always has
// the service's administrators beside its own to decide.
//
// ONE DECISION PER REQUEST, ON ANY NODE (#1590). Every row is a replicated
// copy, so two nodes asked at once both found a request pending: an act was
// run twice by two approvals, and run though its requester was told it was
// withdrawn. Whoever decides — an approval, a refusal, a withdrawal, the
// expiry — first takes the request's one cluster claim (`take()`), and
// nobody else can. A refusal or a withdrawal that is rolled back gives the
// claim back. AN APPROVAL KEEPS IT ONCE THE ACT MAY HAVE STARTED: the row is
// committed as `approved` before the act runs, so a node that stops halfway
// leaves a row that says so, which the job ends as `failed` with the outcome
// unknown, and which nobody can approve a second time.
//
// WHO MAY DECIDE IS FIXED WHEN THE ACT IS HELD (#3174). A row held in the
// default realm keeps in `also` the realm whose administrators may decide it
// too, and is not asked again: turning that realm's setting off later leaves
// the row theirs to decide. That is safe, because it adds nobody: they were
// approvers when the act was asked for, each decision still checks the
// caller's authority and that they are not the requester, and the row expires.
// Read afresh instead, the switch would take a waiting act's approvers away.
//
// A LIBRARY (rule 3): it registers no route — `mgmt-api/admin_api.ts` carries
// the two operations and the console page draws from them — and its job is
// registered when the composition root installs the instance.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import SecurityOperations = require('../common/security_operations');
import stsCrypto = require('../common/crypto');
import writeScope = require('../persistence/write_scope');
import AdminCoreProperties = require('./properties');
import configDump = require('./config_dump');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

type Json = any;

// The scheduler job, and how often it runs.
const JOB = 'admin.dual-control';
const JOB_EVERY_MS = AdminCoreProperties.DUAL_CONTROL_JOB_EVERY_MS;

// How long a finished request is kept for the console to show, seconds.
const RETENTION_S = AdminCoreProperties.DUAL_CONTROL_RETENTION_S;

// The scope of a request's one decision claim, kept in the GLOBAL tier as the
// requests are (`persistence/tiers.js`), so two cells cannot both decide.
const CLAIM_SCOPE = 'admin.dual-control';

// How long past a request's last possible moment its claim outlives it.
const CLAIM_SLACK_S = 3600;

// How long a decision may take before the job calls it abandoned: longer than
// the replay's own 120 s limit and the commit after it.
const ABANDONED_S = AdminCoreProperties.DUAL_CONTROL_ABANDONED_S;
const HELD_ACT_ANSWER_MS = AdminCoreProperties.DUAL_CONTROL_ANSWER_MS;
const RUNNING_MAX_S = AdminCoreProperties.DUAL_CONTROL_RUNNING_MAX_S;

// The longest from taking the claim to starting the act. Far under
// ABANDONED_S, so an act never starts on a request the job may have ended.
const START_WITHIN_S = AdminCoreProperties.DUAL_CONTROL_START_WITHIN_S;

// How often, and how far apart, a decision that came second looks for what
// the first one decided, before it answers that one is under way.
const WINNER_READS = AdminCoreProperties.DUAL_CONTROL_WINNER_READS;
const WINNER_READ_MS = AdminCoreProperties.DUAL_CONTROL_WINNER_READ_MS;

// The most pending requests one realm holds; past it a new hold is refused
// (STS-ADMIN-0975). Counted from the rows this process holds, so two nodes
// holding acts at once can pass it by as many.
const MAX_PENDING = AdminCoreProperties.DUAL_CONTROL_MAX_PENDING;

// The id prefix, so an id is recognisably one of these in a log line.
const ID_PREFIX = 'dc_';

// The lifecycle: `pending`, then exactly once one of the others. `approved`
// is committed before the act runs and becomes `done` or `failed` when it
// has; one found old was left by a process that stopped, and the job ends it
// as `failed`, the outcome unknown.
const STATES = Object.freeze(['pending', 'approved', 'done', 'failed',
                              'refused', 'withdrawn', 'expired']);

// The settings.
const SETTING = 'admin.dualControl';
const LIFETIME_SETTING = 'admin.dualControlLifetimeHours';
// The mode, whose development asks no second administrator (#3670).
const MODE_SETTING = 'global.mode';
const SUPERVISOR_SETTING = 'roles.agentSupervisorGroup';

// Whether SCIM may change administrators. Switching it off is held (#3279;
// rcbj, 2026-12-24, to the merger); switching it on is not.
const SCIM_SETTING = 'scim.protectAdministrators';

// The console roles whose groups name administrators. ADMIN_READ is among
// them: a read role is an administrator role the console treats as one, and
// granting it is an act rcbj named. The settings that name those groups are
// `common/roles.js`'s, and the Agent Supervisors' group is named beside
// them (`roleGroupSettings()`).
const CONSOLE_ROLE_NAMES = Object.freeze(['ADMIN_READ', 'ADMIN_WRITE',
                                          'SECURITY_ADMIN']);

// The two authorities an approver can need, and the console roster role
// (`admin_rbac.ts`) whose holders are the people who hold each.
const AUTHORITY_ROSTER: Record<string, string> = Object.freeze({
  ADMIN_WRITE: 'write',
  SECURITY_ADMIN: 'security'
});

// The members of a held body never shown on the console or in the API's
// list: private keys and passwords an import carries.
const SECRET_MEMBER = /private|password|secret|passphrase|pkcs12|pfx/i;

// ---------------------------------------------------------------------------
// THE STORE, per realm at its declaration and persisted (persistence/
// CLAUDE.md's minted-row rule), so a pending request survives a restart in
// product mode and every request worker reads the same one. Its tier is
// GLOBAL (`persistence/tiers.js`): a held realm deletion or KEK rotation is
// control-plane state every cell's console must see.
// ---------------------------------------------------------------------------
// A hot path (every row a flush writes): no Entering/Leaving pair.
const requests = realms.map({
  persist: 'dualControl.requests',
  expiresAt: function (row: Json): number | null {
    const until = row && typeof row === 'object' ? Number(row.keepUntil) : 0;
    return until > 0 ? (until + 3600) * 1000 : null;
  }
});

// ---------------------------------------------------------------------------
// THE WORKER THREADS THAT HAVE GONE (#2825), by the run id the pool drew for
// each (`cluster.js`'s `threadRun()`), written by the front process that
// reaped one, in the DEFAULT realm, and read by the job wherever it runs. An
// approved act records the thread running it; a start outlives its threads,
// so without this an act whose thread died read as running for up to
// RUNNING_MAX_S. A row is kept that long and an hour more: past it no act
// can still be waiting on the answer. Global tier, as the requests are.
// ---------------------------------------------------------------------------
// A hot path (every row a flush writes): no Entering/Leaving pair.
const goneThreads = realms.map({
  persist: 'dualControl.goneThreads',
  expiresAt: function (row: Json): number | null {
    const at = row && typeof row === 'object' ? Number(row.at) : 0;
    return at > 0 ? (at + RUNNING_MAX_S + 3600) * 1000 : null;
  }
});

// The parts of a `realms.map()` store this module uses.
interface Store {
  get(key: string): any;
  set(key: string, value: any): unknown;
  delete(key: string): boolean;
  forEach(fn: (value: any, key: string) => void): void;
}

// Who asked, or who decided, as `/admin-api`'s gate named them
// (`res.locals.apiCaller`).
interface Caller {
  kind: string;
  name: string;
  sub?: string;
  clientId?: string;
  realm?: string;
  authTime?: number;
  roles?: string[];
}

// What a predicate is handed besides the body.
interface RowContext {
  // Whether two-person approval is on in a realm (the ambient one for '').
  onIn(realmId: string): boolean;
  // The people holding a console roster role (`write`, `security`) here.
  holders(rosterRole: string): string[];
  // Whether a group, by its cn or its DN, is a console role's group, or the
  // realm's group of Agent Supervisors.
  isRoleGroup(group: string): boolean;
  // The roles a group confers, by its cn or its DN, in one text.
  rolesOfGroup(group: string): string;
  // The settings a settings operation's body would change that name such a
  // group.
  groupSettingsChanged(body: Json): string[];
  // Whether that body switches `scim.protectAdministrators` off, in the realm
  // given ('' the ambient one).
  endsScimProtection(body: Json, realmId: string): boolean;
  // What those settings name now and who is in the groups they would name.
  groupSettingsBasis(body: Json, all: boolean): string;
  // The same of a realm's own setting written from outside it, in the realm
  // the body's `id` names; '' where it changes none of them.
  realmGroupBasis(body: Json): string;
  // Whether revoking this certificate takes a signing key of the realm out of
  // use: one that signs now or next (a credential signer included), or a
  // retired one revoked as compromised.
  endsSigningKey(body: Json): boolean;
}

// One held act.
interface HeldRow {
  // The `/admin-api` operation.
  operationId: string;
  // What it does, for the console, the API's list and the audit row.
  what: string;
  // For a row of REFUSED: what to do instead.
  instead?: string;
  // For a row of REFUSED: its code and its sentence, when they are not the
  // role group's (STS-ADMIN-1142).
  code?: string;
  refusal?: string;
  // Held only when this answers true; absent, always.
  when?: (body: Json, ctx: RowContext) => boolean;
  // WHAT THE ACT WOULD DO THAT ITS BODY DOES NOT SAY (#3279), as one text:
  // read when it is held and again when it is approved. An approver agrees
  // to the act as it was asked for, so one whose basis has changed since is
  // not run (STS-ADMIN-1140).
  basis?: (body: Json, ctx: RowContext) => string;
  // What the approver is told beside `what`, read when it is held: what the
  // act would do that its body does not say (#3589).
  describe?: (body: Json) => string;
  // A realm, other than the one the act is made in, whose own setting also
  // holds it (a realm removed, or a realm's own settings written from
  // outside it).
  alsoIn?: (body: Json) => string;
  // An act on the settings of the realm it is asked in, which that realm's
  // administrators decide beside the service's, whatever settings it names
  // (`subjectOf()`).
  settings?: boolean;
  // THE SCHEDULER'S JOB THIS ACT QUEUES (#3174). An administrator's Run now of
  // it is the same act by another door, so it is held AS this one: `body` turns
  // the run's params into this operation's body, or answers null when they
  // ask for another act.
  run?: { job: string; route: string; action: string;
          body: (params: Json) => Json | null };
}

// The setting `admin.dualControl` being turned off, or its lifetime changed,
// by a body of the settings operations: the control holding its own off
// switch, or one administrator could take it off and then act alone.
function touchesControl(key: unknown): boolean {
  log.debug("Entering touchesControl().");
  const k = String(key || '').trim();
  log.debug("Leaving touchesControl().");
  return k === SETTING || k === LIFETIME_SETTING || k === MODE_SETTING;
}

// Whether a raw setting value reads as on.
function readsOn(value: unknown): boolean {
  log.debug("Entering readsOn().");
  const v = String(value === undefined || value === null ? '' : value)
    .trim().toLowerCase();
  log.debug("Leaving readsOn().");
  return v === 'true' || v === '1' || v === 'on' || v === 'yes';
}

// WHERE A PKI ACT'S SCOPE IS HELD TOO (#3174): the realm the scope names, and
// the default realm for the service's own branches (`*service`, `*process`),
// which every realm's page may act on. '' is the realm the request is in, as
// `PkiAdmin.scopeFrom()` reads it.
function scopeRealm(body: Json): string {
  log.debug("Entering scopeRealm().");
  const scope = String((body || {}).scope || '').trim();
  log.debug("Leaving scopeRealm().");
  return scope.charAt(0) === '*' ? realms.DEFAULT_ID
    : (scope === 'default' ? '' : scope);
}

// The key units a run's params name; none is every unit, as the job reads it.
function unitsOf(params: Json): Json {
  log.debug("Entering unitsOf().");
  const units = params && params.units;
  log.debug("Leaving unitsOf().");
  return Array.isArray(units) && units.length ? { units: units.map(String) }
    : {};
}

// Whether a value of one of the settings the control holds would be refused
// by the write itself (`config.checkOverride()`): such a write is refused at
// once, by its own handler, rather than after somebody approved it. Loaded
// when used: the settings module is far up a chain this library must not
// load early.
function refusedValue(key: string, value: unknown): boolean {
  log.debug("Entering refusedValue(). " + key);
  const raw = value === undefined || value === null ? '' : String(value);
  const out = !!require('../common/config').checkOverride(key, raw);
  log.debug("Leaving refusedValue(). " + out);
  return out;
}

// Whether a value of `global.mode` leaves product mode.
function leavesProduct(value: unknown): boolean {
  log.debug("Entering leavesProduct().");
  log.debug("Leaving leavesProduct().");
  return String(value === undefined || value === null ? '' : value)
    .trim() !== 'product';
}

// A setting write that would leave the control off or change its lifetime.
// So is one that would leave the realm out of product mode (#3670), since
// development asks no second administrator: otherwise one administrator's
// unheld switch of `global.mode` would be the way round every held act. A
// value the write refuses anyway is not held (`refusedValue()`).
function settingWrite(body: Json): boolean {
  log.debug("Entering settingWrite().");
  const b = body || {};
  const key = String(b.key || '').trim();
  const off = key === LIFETIME_SETTING ? true
    : (key === MODE_SETTING ? leavesProduct(b.value) : !readsOn(b.value));
  // `reset` puts a setting back whatever the action says (#3175).
  const held = touchesControl(b.reset) ||
    (touchesControl(key) && off && !refusedValue(key, b.value));
  log.debug("Leaving settingWrite(). " + held);
  return held;
}

// The value a settings body gives `global.mode`, or undefined where it
// gives none: `{ key, value }` or `{ "global.mode": value }`.
function modeValueIn(body: Json): unknown {
  log.debug("Entering modeValueIn().");
  const b = body || {};
  const out = String(b.key || '').trim() === MODE_SETTING ? b.value
    : (Object.prototype.hasOwnProperty.call(b, MODE_SETTING)
      ? b[MODE_SETTING] : undefined);
  log.debug("Leaving modeValueIn().");
  return out;
}

// WHAT THE APPROVER IS TOLD OF A WRITE THAT LEAVES PRODUCT MODE (#3670):
// after it, two-person approval asks no second administrator there, so an
// approver must know that is what they are agreeing to. '' for any other.
function leavesProductText(body: Json): string {
  log.debug("Entering leavesProductText().");
  const b = body || {};
  const given = modeValueIn(b);
  // `reset` names it, or a reset's or an unset's `key` does.
  const reset = String(b.reset || '').trim() === MODE_SETTING ||
    (String(b.key || '').trim() === MODE_SETTING && given === undefined);
  const out = given !== undefined && leavesProduct(given)
    ? '; it takes the realm out of product mode (global.mode=' +
      String(given).trim() + '), after which two-person approval there ' +
      'asks no second administrator'
    : (reset
      ? '; it puts global.mode back to its default, which may take the ' +
        'realm out of product mode, after which two-person approval there ' +
        'asks no second administrator'
      : '');
  log.debug("Leaving leavesProductText(). " + out.length);
  return out;
}

// WHETHER A NEW REALM WOULD BE BORN WITH A SETTING THE CONTROL HOLDS ON A
// REALM THAT EXISTS (#3670, rcbj 2026-12-30): one of its `overrides` is a
// write `settingWrite()` holds — `global.mode` other than `product`,
// `admin.dualControl` off, its lifetime changed — asked of each override
// as the write it would be, so the two cannot drift apart. Either way the
// realm would run held acts unheld. A realm given none reads the
// process's settings, which are the default realm's, and the control asks
// anything only while that is product (`asksSecondAdministrator()`). A
// value the create refuses anyway is left to it (`refusedValue()`).
function createsUnheld(body: Json): boolean {
  log.debug("Entering createsUnheld().");
  const given = (body || {}).overrides;
  const overrides = given && typeof given === 'object' ? given : {};
  const out = Object.keys(overrides).some(function (key: string) {
    return settingWrite({ key: key.trim(), value: overrides[key] });
  });
  log.debug("Leaving createsUnheld(). " + out);
  return out;
}

// Whether a settings operation's body turns the control off or changes its
// lifetime, whichever of the operations it is.
function controlWrite(operationId: string, body: Json): boolean {
  log.debug("Entering controlWrite(). " + operationId);
  const b = body || {};
  let held = settingWrite(b);
  if (operationId === 'resetSetting') {
    held = SecurityOperations.settingsNamedIn(b).some(touchesControl);
  } else if (operationId === 'setSettings') {
    held = settingWrite({ reset: b.reset }) ||
      Object.keys(b).some(function (key: string) {
        return settingWrite({ key: key, value: b[key] });
      });
  }
  log.debug("Leaving controlWrite(). " + held);
  return held;
}

// A reset of one setting as the write it is: the setting its handler reads,
// put back, whatever value the body carries beside its name.
function asReset(body: Json): Json {
  log.debug("Entering asReset().");
  log.debug("Leaving asReset().");
  const b = body || {};
  return { reset: String(b.reset || b.key || '').trim() };
}
// The members a create of a group carries, read as its handler reads them:
// a list, or one text split at line ends and commas.
function membersIn(body: Json): string[] {
  log.debug("Entering membersIn().");
  const given = (body || {}).members;
  const out = (Array.isArray(given) ? given
    : String(given === undefined || given === null ? '' : given)
      .split(/[\r\n,]+/))
    .map(function (one: unknown): string {
      return String(one === undefined || one === null ? '' : one).trim();
    }).filter(Boolean);
  log.debug("Leaving membersIn(). " + out.length);
  return out;
}

// The name a create of a group gives it, as its handler reads it.
function newGroupIn(body: Json): string {
  log.debug("Entering newGroupIn().");
  log.debug("Leaving newGroupIn().");
  return String((body || {}).group || (body || {}).displayName || '').trim();
}

// THE AGENT SUPERVISORS AN AGENT HOST NAMES (#3523), which replace the
// realm's for its agents and so release them from quarantine, as a change to
// `roles.agentSupervisorGroup` does. The names a body gives, each as the
// directory resolves it (the door does the same before the register reads
// them), in the directory's comparison.
function hostSupervisorsIn(body: Json): string[] {
  log.debug("Entering hostSupervisorsIn().");
  const given = (body || {}).supervisors;
  const agents = require('../common/agents');
  const out = [].concat(given === undefined || given === null ? []
    : given).map(function (one: unknown): string {
    const text = String(one === undefined || one === null ? '' : one).trim();
    const found = text ? agents.principal(text) : null;
    return String((found && found.dn) || text).toLowerCase()
      .replace(/\s*,\s*/g, ',');
  }).filter(Boolean);
  log.debug("Leaving hostSupervisorsIn(). " + out.length);
  return Array.from(new Set(out)).sort();
}

// The supervisors the host a body names has now, in the same form; null for
// no such host.
function hostSupervisorsNow(body: Json): string[] | null {
  log.debug("Entering hostSupervisorsNow().");
  const b = body || {};
  const id = String(b.host === undefined ? (b.id || '') : b.host);
  const held: string[] | null = require('../common/agent_hosts')
    .supervisorsOf(id);
  log.debug("Leaving hostSupervisorsNow(). " + !!held);
  return held === null ? null : Array.from(new Set(held.map(
    function (dn: string): string {
      return String(dn).toLowerCase().replace(/\s*,\s*/g, ',');
    }))).sort();
}

// ---------------------------------------------------------------------------
// THE NAMES OF AN APPLICATION BOUND TO A HOST WITH RULES OF ITS OWN (#3586,
// rcbj's #3589 re-point rule, applied to the application's side). Its
// identifier, GNAP instance identifiers and OAuth client ids are what an
// agent's credential finds the host by, so adding or removing one, or
// renaming the identifier, moves agents onto or off a host that names Agent
// Supervisors of its own. `SecurityOperations.applicationNamesChanged()`
// says which the body changes. Under two-person approval such a change is
// REFUSED, not held (see HOST_FIRST below). Hosts that cannot be read count
// as bound, which refuses the act.
// ---------------------------------------------------------------------------
function applicationNamesNow(body: Json): { row: Json;
                                            current: (a: string) => string[];
                                            clientIds: string[] } | null {
  log.debug("Entering applicationNamesNow().");
  const identifier = String((body || {}).application || '').trim();
  const row: Json = identifier
    ? require('../common/applications').get(identifier) : null;
  if (!row) {
    log.debug("Leaving applicationNamesNow(). No such application.");
    return null;
  }
  const fields = row.fields || {};
  const current = function (attribute: string): string[] {
    log.debug("Entering current().");
    if (attribute === 'appidentifier') {
      log.debug("Leaving current(). The identifier.");
      return [String(row.identifier)];
    }
    const key = Object.keys(fields).filter(function (name) {
      return name.toLowerCase() === attribute;
    })[0];
    log.debug("Leaving current().");
    return key ? [].concat(fields[key]).map(String) : [];
  };
  log.debug("Leaving applicationNamesNow().");
  return { row: row, current: current, clientIds: current('oauthclientid') };
}

function ownRuleHostsNow(names: { row: Json; clientIds: string[] }):
    string[] {
  log.debug("Entering ownRuleHostsNow().");
  let out: string[] = [];
  try {
    out = require('../common/agent_hosts').ownRuleHostsOf(
      String(names.row.identifier), names.clientIds);
  } catch (e) {
    log.debug("Caught in ownRuleHostsNow(): " + ((e && e.message) || e));
    out = ['(unreadable)'];
  }
  log.debug("Leaving ownRuleHostsNow(). " + out.length);
  return out;
}

function repointsOwnRuleHost(action: string, body: Json): boolean {
  log.debug("Entering repointsOwnRuleHost(). " + action);
  const names = applicationNamesNow(body);
  const moved = names
    ? SecurityOperations.applicationNamesChanged(action, body || {},
                                                 names.current) : [];
  const out = !!names && moved.length > 0 && ownRuleHostsNow(names).length > 0;
  log.debug("Leaving repointsOwnRuleHost(). " + out);
  return out;
}

// WHAT TO DO INSTEAD (#3586, rcbj's decision of 2026-12-30): these acts are
// REFUSED under two-person approval, not held, because holding them would
// add their operations to `DualControlRequest.operationId`, the published
// list of every act an approval can carry. The way through is the host:
// what moves agents onto it is the host's rules, and a change of those is
// a held act (`updateAgentHost`), which a second administrator approves.
const HOST_FIRST = 'Change that agent host first: take away its Agent ' +
  'Supervisors and operation classes, or name another application on it ' +
  '(POST /admin-api/agent-hosts/update, which a second administrator ' +
  'approves). Then make this change, and give the host its rules back.';

// The rows of the four acts that write an application's names.
function repointRow(operationId: string, action: string): HeldRow {
  log.debug("Entering repointRow(). " + operationId);
  log.debug("Leaving repointRow().");
  return { operationId: operationId,
    what: 'Change the names of an application whose agent host names ' +
          'Agent Supervisors or operation classes of its own',
    code: 'STS-AGENT-1047',
    refusal: 'Two-person approval is on, and this change of an ' +
      'application\'s names would move agents onto or off an agent host ' +
      'that names Agent Supervisors or operation classes of its own.',
    instead: HOST_FIRST,
    when: function (body: Json): boolean {
      return repointsOwnRuleHost(action, body);
    } };
}

// AN APPLICATION MADE OR FORGOTTEN THAT SUCH A HOST NAMES (#3586). A host
// keeps naming an application after it is forgotten, so a forget and a create
// of the same identifier are a re-point in two acts, and each is refused as
// the re-point is. The hosts, by the identifier and by the client ids the act
// brings or takes; hosts that cannot be read count as such a host.
function arrivalHostsNow(action: string, body: Json): string[] {
  log.debug("Entering arrivalHostsNow(). " + action);
  const names = action === 'forget' ? applicationNamesNow(body) : null;
  if (action === 'forget' && !names) {
    log.debug("Leaving arrivalHostsNow(). No such application.");
    return [];
  }
  let out: string[] = [];
  try {
    const hosts = require('../common/agent_hosts');
    SecurityOperations.applicationArrivals(action, body || {},
      names ? names.current : function (): string[] {
        return [];
      }).forEach(function (one) {
      hosts.ownRuleHostsOf(one.identifier, one.clientIds)
        .forEach(function (host: string) {
          if (out.indexOf(host) < 0) {
            out.push(host);
          }
        });
    });
  } catch (e) {
    log.debug("Caught in arrivalHostsNow(): " + ((e && e.message) || e));
    out = ['(unreadable)'];
  }
  log.debug("Leaving arrivalHostsNow(). " + out.length);
  return out.sort();
}

// The rows of the three acts that make or remove an application.
function arrivalRow(operationId: string, action: string): HeldRow {
  log.debug("Entering arrivalRow(). " + operationId);
  log.debug("Leaving arrivalRow().");
  return { operationId: operationId,
    what: (action === 'forget' ? 'Delete' : 'Create') + ' an application ' +
          'an agent host with Agent Supervisors or operation classes of ' +
          'its own names',
    code: 'STS-AGENT-1047',
    refusal: 'Two-person approval is on, and this ' + (action === 'forget'
      ? 'delete' : 'create') + ' of an application would move agents onto ' +
      'or off an agent host that names it and names Agent Supervisors or ' +
      'operation classes of its own.',
    instead: HOST_FIRST,
    when: function (body: Json): boolean {
      return arrivalHostsNow(action, body).length > 0;
    } };
}

// THE OPERATION CLASSES AN AGENT HOST NAMES (#3584), which replace the
// realm's for its agents and so may make an operation laxer, as a change to
// `agents.operationClasses` may. The classes a body gives, in one form; what
// is not a list of them is held too, and refused by the register.
function hostClassesIn(body: Json): string[] | null {
  log.debug("Entering hostClassesIn().");
  const given = (body || {}).operationClasses;
  const out: string[] | null = require('../common/agent_operations').keyOf(
    typeof given === 'string' ? [given] : given);
  log.debug("Leaving hostClassesIn(). " + !!out);
  return out;
}

// The classes the host a body names has now, in the same form; null for no
// such host.
function hostClassesNow(body: Json): string[] | null {
  log.debug("Entering hostClassesNow().");
  const b = body || {};
  const id = String(b.host === undefined ? (b.id || '') : b.host);
  const held: string[] | null = require('../common/agent_hosts')
    .operationClassesOf(id);
  const out: string[] | null = held === null ? null
    : require('../common/agent_operations').keyOf(held);
  log.debug("Leaving hostClassesNow(). " + !!out);
  return out;
}

// Whether an update of a host changes its operation classes.
function hostClassesChanged(body: Json): boolean {
  log.debug("Entering hostClassesChanged().");
  if (!Object.prototype.hasOwnProperty.call(body || {}, 'operationClasses')) {
    log.debug("Leaving hostClassesChanged(). Not sent.");
    return false;
  }
  const now = hostClassesNow(body);
  const given = hostClassesIn(body);
  const out = now === null || given === null ||
    JSON.stringify(now) !== JSON.stringify(given);
  log.debug("Leaving hostClassesChanged(). " + out);
  return out;
}

// Whether an update points a host that has operation classes, or is given
// them, at another application or client id (#3589): its classes then
// reach other agents.
function hostRepointed(body: Json): boolean {
  log.debug("Entering hostRepointed().");
  const b = body || {};
  const id = String(b.host === undefined ? (b.id || '') : b.host);
  const out: boolean = require('../common/agent_hosts').repoints(id, b);
  log.debug("Leaving hostRepointed(). " + out);
  return out;
}

// Whether an update takes a host's classes to agents they were not set for
// (#3589): sending them again once another agent holds a client of it.
function hostReachChanged(body: Json): boolean {
  log.debug("Entering hostReachChanged().");
  const b = body || {};
  const id = String(b.host === undefined ? (b.id || '') : b.host);
  const out: boolean = require('../common/agent_hosts').reachChanges(id, b);
  log.debug("Leaving hostReachChanged(). " + out);
  return out;
}

// How many of the agents a host's classes would reach a held request names.
const REACH_SHOWN = 20;

// Whether a body sends a host's operation classes at all.
function hostClassesSent(body: Json): boolean {
  log.debug("Entering hostClassesSent().");
  const out = Object.prototype.hasOwnProperty.call(body || {},
    'operationClasses');
  log.debug("Leaving hostClassesSent(). " + out);
  return out;
}

// Whom a host's classes would reach after an update that sends them or
// points the host elsewhere, as the approver reads it (#3589); '' for
// another update.
function hostReachText(body: Json): string {
  log.debug("Entering hostReachText().");
  const b = body || {};
  if (!hostClassesSent(b) && !hostRepointed(b)) {
    log.debug("Leaving hostReachText(). Not written.");
    return '';
  }
  const id = String(b.host === undefined ? (b.id || '') : b.host);
  const reach: string[] | null = require('../common/agent_hosts')
    .reachAfter(id, b);
  const all = reach || [];
  const pairs = all.slice(0, REACH_SHOWN).map((one) => {
    const at = one.indexOf(' ');
    return one.slice(0, at) + ' (agent ' + one.slice(at + 1) + ')';
  });
  const more = all.length > REACH_SHOWN
    ? ' and ' + (all.length - REACH_SHOWN) + ' more' : '';
  const out = '; its classes would be the own layer of ' +
    (pairs.length ? pairs.join(', ') + more : 'no agent');
  log.debug("Leaving hostReachText(). " + pairs.length);
  return out;
}

// Whether an update of a host changes its Agent Supervisors (#3523).
function hostSupervisorsChanged(body: Json): boolean {
  log.debug("Entering hostSupervisorsChanged().");
  if (!Object.prototype.hasOwnProperty.call(body || {}, 'supervisors')) {
    log.debug("Leaving hostSupervisorsChanged(). Not sent.");
    return false;
  }
  const now = hostSupervisorsNow(body);
  const out = now === null ||
    JSON.stringify(now) !== JSON.stringify(hostSupervisorsIn(body));
  log.debug("Leaving hostSupervisorsChanged(). " + out);
  return out;
}

// What the settings operations' rows say.
const SETTINGS_WHAT = 'Change two-person approval, which group holds an ' +
  'administrator role or supervises agents, take the service out of ' +
  'product mode, or switch off the protection of administrators from SCIM';
const REALM_SETTING_WHAT = 'Turn a realm\'s two-person approval off, change ' +
  'its lifetime, change its Agent Supervisors, take it out of product ' +
  'mode, or switch off the protection of its administrators from SCIM';

// ---------------------------------------------------------------------------
// THE TABLE. One row per `/admin-api` operation; see the header.
// ---------------------------------------------------------------------------
const HELD: ReadonlyArray<HeldRow> = Object.freeze([
  // DELETING A REALM. Held by the setting where the act is made, or in the
  // realm being removed.
  { operationId: 'removeRealm', what: 'Remove a trust realm',
    alsoIn: function (body: Json): string {
      return String((body || {}).id || '');
    } },
  // GRANTING AN ADMINISTRATOR ROLE, through each door that grants one: the
  // roster, the role register (a member, or a client conferring the role on
  // everybody who signs in through it) and the role's group.
  { operationId: 'grantAdminRole',
    what: 'Grant an administrator role' },
  { operationId: 'addRoleMember',
    what: 'Add a member to an administrator role',
    when: function (body: Json): boolean {
      return CONSOLE_ROLE_NAMES.indexOf(
        String((body || {}).role || '').trim().toUpperCase()) >= 0;
    } },
  { operationId: 'addRoleConferringClient',
    what: 'Let a client confer an administrator role',
    when: function (body: Json): boolean {
      return CONSOLE_ROLE_NAMES.indexOf(
        String((body || {}).role || '').trim().toUpperCase()) >= 0;
    } },
  // The group of Agent Supervisors too (#3271): they release from quarantine.
  { operationId: 'addGroupMember',
    what: 'Add a member to an administrator role\'s group',
    when: function (body: Json, ctx: RowContext): boolean {
      return ctx.isRoleGroup(String((body || {}).group || '').trim());
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.rolesOfGroup(String((body || {}).group || '').trim());
    } },
  // TAKING THE CONTROL OUT OF FORCE: a revoke that would leave fewer than
  // two people holding Admin Write or Security Administrator (see the
  // header's single-administrator rule).
  { operationId: 'revokeAdminRole',
    what: 'Revoke an administrator role from one of the last two holders',
    when: function (body: Json, ctx: RowContext): boolean {
      const role = String((body || {}).role || '').trim();
      if (role !== 'write' && role !== 'security') {
        return false;
      }
      const name = String((body || {}).username || '').trim().toLowerCase();
      const holders = ctx.holders(role).map(function (one: string) {
        return one.toLowerCase();
      });
      return holders.indexOf(name) >= 0 && holders.length - 1 < 2;
    } },
  // THE CERTIFICATE AUTHORITY: re-keying the Root, a branch, an Issuing CA.
  { operationId: 'buildPkiRoot', what: 'Re-key the Root CA',
    alsoIn: function (): string {
      return realms.DEFAULT_ID;
    } },
  { operationId: 'buildPkiScope',
    what: 'Re-key an Intermediate CA and its branch', alsoIn: scopeRealm },
  { operationId: 'reissuePkiUseCase', what: 'Re-key an Issuing CA',
    alsoIn: scopeRealm },
  { operationId: 'rekeyPkiCaIntoHsm', what: 'Re-key a CA into the HSM',
    alsoIn: function (body: Json): string {
      return String((body || {}).tier || '').trim() === 'root'
        ? realms.DEFAULT_ID : scopeRealm(body);
    } },
  // Revoking an issuing CA: a serial on the Root's or an Intermediate's list
  // is a CA certificate, since those two issue nothing else. Revoking the
  // certificate of a key the realm signs with rotates that key, which is
  // `rotateSigningKeys`' act (#3174).
  { operationId: 'revokePkiCertificate',
    what: 'Revoke a CA or signing certificate',
    when: function (body: Json, ctx: RowContext): boolean {
      const ca = String((body || {}).ca || '').trim();
      return ca === 'root' || ca === 'intermediate' ||
             ctx.endsSigningKey(body);
    },
    alsoIn: function (body: Json): string {
      return String((body || {}).ca || '').trim() === 'root'
        ? realms.DEFAULT_ID : scopeRealm(body);
    } },
  // Replacing a trust anchor: an imported CA, the client-certificate
  // truststore, the signer truststore.
  { operationId: 'importPkiCa',
    what: 'Import a CA in place of one built here',
    // The Root is the service's, whatever scope is named (#3269).
    alsoIn: function (body: Json): string {
      return String((body || {}).useCase || '').trim() === 'root'
        ? realms.DEFAULT_ID : scopeRealm(body);
    } },
  { operationId: 'addTrustAnchors',
    what: 'Add a client-certificate trust anchor' },
  { operationId: 'removeTrustAnchor',
    what: 'Remove a client-certificate trust anchor' },
  { operationId: 'addSignerTrustAnchors', what: 'Add a signer trust anchor' },
  { operationId: 'removeSignerTrustAnchor',
    what: 'Remove a signer trust anchor' },
  // THE SIGNING KEYS: rotate on demand, import an operator's key, and retire
  // (destroy) an imported one — unpinning is the one act that retires an
  // operator-supplied signing key.
  { operationId: 'rotateSigningKeys', what: 'Rotate signing keys on demand',
    run: { job: 'signing.rotate-now', route: '/admin-api/keys/:action',
      action: 'rotate',
      body: function (params: Json): Json | null {
        return params && params.emergency ? null : unitsOf(params);
      } } },
  { operationId: 'rotateSigningKeysEmergency',
    what: 'Rotate signing keys as compromised',
    run: { job: 'signing.rotate-now', route: '/admin-api/keys/:action',
      action: 'emergency',
      body: function (params: Json): Json | null {
        return params && params.emergency
          ? Object.assign({ confirm: params.confirm }, unitsOf(params)) : null;
      } } },
  { operationId: 'pinPkiKeyPair', what: 'Import a signing key',
    alsoIn: scopeRealm },
  { operationId: 'unpinPkiKeyPair', what: 'Retire an imported signing key',
    alsoIn: scopeRealm },
  // THE KEY-ENCRYPTION KEY.
  // One key seals every realm's, so the service's own setting holds it
  // whichever realm's address the request came to.
  { operationId: 'rotateKek', what: 'Rotate the key-encryption key',
    run: { job: 'keys.kek-rotate-now', route: '/admin-api/encryption/:action',
      action: 'rotate-kek',
      body: function (): Json {
        return {};
      } },
    alsoIn: function (): string {
      return realms.DEFAULT_ID;
    } },
  // WHO SUPERVISES AN AGENT HOST'S AGENTS (#3523), AND THE OPERATION CLASSES
  // IT NAMES (#3584): a host created with either of its own, and an update
  // that changes either. A body that sends them back as they are is not
  // held, so the console's forms, which send every field of theirs, hold
  // only what they change.
  { operationId: 'createAgentHost',
    what: 'Create an agent host with Agent Supervisors or operation ' +
      'classes of its own',
    when: function (body: Json): boolean {
      const classes = hostClassesIn(body);
      return hostSupervisorsIn(body).length > 0 || classes === null ||
        classes.length > 0;
    } },
  { operationId: 'updateAgentHost',
    what: 'Change the Agent Supervisors or the operation classes of an ' +
      'agent host, or point a host with classes at another application',
    when: function (body: Json): boolean {
      return hostSupervisorsChanged(body) || hostClassesChanged(body) ||
        hostRepointed(body) || hostReachChanged(body);
    },
    // What a host held before #3584 was approved on reads as it did: the
    // supervisors alone, while the host names no classes and the body
    // neither sends them nor points it elsewhere. Otherwise it was approved
    // on its classes, on where it points and on whom its classes would
    // reach after it (#3589): a host pointed elsewhere, or an agent bound to
    // a client of it, since the request was held makes the approval stale.
    basis: function (body: Json): string {
      const classes = hostClassesNow(body);
      const b = body || {};
      const id = String(b.host === undefined ? (b.id || '') : b.host);
      const hosts = require('../common/agent_hosts');
      return (classes !== null && classes.length > 0) || hostClassesSent(b)
        || hostRepointed(b)
        ? JSON.stringify([hostSupervisorsNow(body), classes,
          hosts.mappingOf(id), hosts.reachAfter(id, b)])
        : JSON.stringify(hostSupervisorsNow(body));
    },
    // Whom the classes would reach, for the approver (#3589).
    describe: function (body: Json): string {
      return hostReachText(body);
    } },
  // THE CONTROL'S OWN OFF SWITCH, at every door that writes a setting, AND
  // WHICH GROUP HOLDS AN ADMINISTRATOR ROLE (#3279), whoever is in the group
  // named. Those settings are the process's (`perProcess`), so no realm
  // carries one and `setRealmSetting` refuses them
  // (`tests/dual_control_doors.js`).
  { operationId: 'setSetting', settings: true, what: SETTINGS_WHAT,
    // That it leaves product mode, for the approver (#3670).
    describe: function (body: Json): string {
      return leavesProductText(body);
    },
    when: function (body: Json, ctx: RowContext): boolean {
      return controlWrite('setSetting', body) ||
        ctx.groupSettingsChanged(body).length > 0 ||
        ctx.endsScimProtection(body, '');
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.groupSettingsBasis(body, false);
    } },
  { operationId: 'setSettings', settings: true, what: SETTINGS_WHAT,
    // That it leaves product mode, for the approver (#3670).
    describe: function (body: Json): string {
      return leavesProductText(body);
    },
    when: function (body: Json, ctx: RowContext): boolean {
      return controlWrite('setSettings', body) ||
        ctx.groupSettingsChanged(body).length > 0 ||
        ctx.endsScimProtection(body, '');
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.groupSettingsBasis(body, false);
    } },
  { operationId: 'resetSetting', settings: true, what: SETTINGS_WHAT,
    // That it leaves product mode, for the approver (#3670).
    describe: function (body: Json): string {
      return leavesProductText(body);
    },
    when: function (body: Json, ctx: RowContext): boolean {
      return controlWrite('resetSetting', body) ||
        ctx.groupSettingsChanged(asReset(body)).length > 0 ||
        ctx.endsScimProtection(asReset(body), '');
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.groupSettingsBasis(asReset(body), false);
    } },
  { operationId: 'resetAllSettings', settings: true,
    what: 'Reset every setting, two-person approval with them',
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.groupSettingsBasis(body, true);
    } },
  { operationId: 'setRealmSetting',
    what: REALM_SETTING_WHAT,
    // That it leaves product mode, for the approver (#3670).
    describe: function (body: Json): string {
      return leavesProductText(body);
    },
    when: function (body: Json, ctx: RowContext): boolean {
      return settingWrite(body) ||
        ctx.endsScimProtection(body, String((body || {}).id || '')) ||
        ctx.realmGroupBasis(body) !== '';
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.realmGroupBasis(body);
    },
    alsoIn: function (body: Json): string {
      return String((body || {}).id || '');
    } },
  { operationId: 'unsetRealmSetting',
    what: REALM_SETTING_WHAT,
    // That it leaves product mode, for the approver (#3670).
    describe: function (body: Json): string {
      return leavesProductText(body);
    },
    when: function (body: Json, ctx: RowContext): boolean {
      return touchesControl((body || {}).key) ||
        ctx.endsScimProtection({ reset: (body || {}).key },
                               String((body || {}).id || '')) ||
        ctx.realmGroupBasis({ id: (body || {}).id,
                              reset: (body || {}).key }) !== '';
    },
    basis: function (body: Json, ctx: RowContext): string {
      return ctx.realmGroupBasis({ id: (body || {}).id,
                                   reset: (body || {}).key });
    },
    alsoIn: function (body: Json): string {
      return String((body || {}).id || '');
    } }
]);

// ACTS REFUSED RATHER THAN HELD, because another act does the same and is a
// row above. The published API names every act an approval can carry
// (`DualControlRequest.operationId`), and one more there would break a client
// that reads it strictly.
const REFUSED: ReadonlyArray<HeldRow> = Object.freeze([
  // AN APPLICATION'S NAMES, and an application made or deleted, where an
  // agent host naming it names Agent Supervisors or operation classes of
  // its own (#3586): see repointsOwnRuleHost() and arrivalHostsNow(). The
  // act that does the same is the host's own change (HOST_FIRST).
  repointRow('setApplicationAttribute', 'set'),
  repointRow('addApplicationValue', 'add'),
  repointRow('removeApplicationValue', 'remove'),
  repointRow('updateApplicationFields', 'update-fields'),
  arrivalRow('createApplication', 'create'),
  arrivalRow('importApplicationLdif', 'import-ldif'),
  arrivalRow('deleteApplication', 'forget'),
  { operationId: 'createGroup',
    what: 'Create an administrator role\'s group with members',
    instead: 'Create the group with nobody in it, then add each member, ' +
      'which a second administrator approves.',
    when: function (body: Json, ctx: RowContext): boolean {
      return membersIn(body).length > 0 &&
        ctx.isRoleGroup(newGroupIn(body));
    } },
  // A REALM BORN WITH THE CONTROL UNDONE (#3670, rcbj 2026-12-30): what
  // changing an existing realm's mode or control is held for
  // (`settingWrite()`), done at its creation. Refused rather than held, for
  // the reason above: made without it and then set, the setting is held.
  { operationId: 'createRealm',
    what: 'Create a trust realm outside product mode, or with two-person ' +
          'approval off or its lifetime changed',
    refusal: 'Two-person approval is on, and this would bring a realm ' +
      'into being where it holds nothing as it should: outside product ' +
      'mode, with admin.dualControl off, or with ' +
      'admin.dualControlLifetimeHours changed.',
    code: 'STS-ADMIN-1164',
    instead: 'Create the realm without that override, in product mode with ' +
      'two-person approval as it is, then set it on the realm ' +
      '(setRealmSetting), which a second administrator approves.',
    when: function (body: Json): boolean {
      return createsUnheld(body);
    } }
]);

interface DualControlDeps {
  log: typeof log;
  config: any;
  audit: any;
  errorCodes: any;
  realms: any;
  requests: Store;
  // The worker threads that have gone, in the default realm (#2825).
  goneThreads: Store;
  now: () => number;
  // Loaded when used, never at load: each is far up a chain this library
  // must not load early.
  loadRbac(): any;
  loadRoles(): any;
  loadRolePermissions(): any;
  loadScheduler(): any;
  loadMode(): any;
  loadClaims(): any;
  loadPersistence(): any;
  loadSigningRotation(): any;
  loadCredentialSigner(): any;
  loadAdminScope(): any;
  // Whether the node running an approved act is alive (`cluster.js`).
  runnerAlive(runner: Json): boolean | null;
  // This node and start, recorded on an approved row.
  runner(): Json;
}

/**
 * Two-person approval of the acts `HELD` names: the hold, the decision, the
 * replay through a handler the management API hands in, the expiry job.
 */
class DualControl {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the logger, settings, audit log, error codes, realms, the
   *   store, a clock and lazy loaders
   */
  constructor(private readonly deps: DualControlDeps) {
    deps.log.debug("Entering DualControl.constructor().");
    deps.log.debug("Leaving DualControl.constructor().");
  }

  /**
   * The dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): DualControlDeps {
    log.debug("Entering DualControl.defaultDeps().");
    const lazy = function (name: string, path: string): () => any {
      log.debug("Entering lazy(). " + name);
      log.debug("Leaving lazy().");
      return function (): any {
        log.debug("Entering " + name + "().");
        log.debug("Leaving " + name + "().");
        return require(path);
      };
    };
    log.debug("Leaving DualControl.defaultDeps().");
    return {
      log: log,
      config: require('../common/config'),
      audit: require('../common/audit'),
      errorCodes: require('../common/error_codes'),
      realms: realms,
      requests: requests,
      goneThreads: goneThreads,
      // A hot path (every read asks the clock): no Entering/Leaving pair.
      now: function (): number {
        return Date.now();
      },
      loadRbac: lazy('loadRbac', '../admin-ui/admin_rbac'),
      loadRoles: lazy('loadRoles', '../common/roles'),
      loadRolePermissions: lazy('loadRolePermissions',
                                '../common/role_permissions'),
      loadScheduler: lazy('loadScheduler', '../cluster/scheduler'),
      loadMode: lazy('loadMode', '../common/mode'),
      loadClaims: lazy('loadClaims', '../cluster/cluster_claims'),
      loadPersistence: lazy('loadPersistence', '../persistence/persistence'),
      loadSigningRotation: lazy('loadSigningRotation',
                                '../common/signing_rotation'),
      loadCredentialSigner: lazy('loadCredentialSigner',
                                 '../common/credential_signer'),
      loadAdminScope: lazy('loadAdminScope', '../admin-ui/admin_scope'),
      runnerAlive: function (runner: Json): boolean | null {
        return require('../cluster/cluster').runnerAlive(runner);
      },
      runner: function (): Json {
        const cluster = require('../cluster/cluster');
        // The thread too (#2825): '' in a front process.
        return { node: cluster.nodeId() || '', start: cluster.startId(),
                 thread: cluster.threadRun() };
      }
    };
  }

  // -------------------------------------------------------------------------
  // SETTINGS AND THE TABLE
  // -------------------------------------------------------------------------
  /**
   * Whether two-person approval is on in a realm.
   *
   * @param realmId - the realm, or '' for the ambient one
   * @returns true when `admin.dualControl` is on there
   */
  on(realmId?: string): boolean {
    const { log, config, realms } = this.deps;
    log.debug("Entering DualControl.on(). " + (realmId || '(ambient)'));
    let out = false;
    const id = String(realmId || '');
    if (!id || id === realms.currentId()) {
      out = config.value(SETTING) === true;
    } else {
      const realm = realms.get(id);
      out = !!realm && realms.run(realm, function () {
        return config.value(SETTING) === true;
      });
    }
    log.debug("Leaving DualControl.on(). " + out);
    return out;
  }

  /**
   * How long a held request waits for a decision, in seconds.
   *
   * @returns the lifetime
   */
  lifetimeS(): number {
    const { log, config } = this.deps;
    log.debug("Entering DualControl.lifetimeS().");
    const hours = Number(config.value(LIFETIME_SETTING));
    log.debug("Leaving DualControl.lifetimeS().");
    return (Number.isFinite(hours) && hours > 0 ? hours : 24) * 3600;
  }

  /**
   * The table's row for an operation, whatever its body.
   *
   * @param operationId - the `/admin-api` operation
   * @returns the row, or null when the operation is never held
   */
  rowOf(operationId: string): HeldRow | null {
    const { log } = this.deps;
    log.debug("Entering DualControl.rowOf(). " + operationId);
    const row = HELD.concat(REFUSED).filter(function (one: HeldRow) {
      return one.operationId === operationId;
    })[0] || null;
    log.debug("Leaving DualControl.rowOf(). " + !!row);
    return row;
  }

  /**
   * The table, as the console and `GET /admin-api/approvals` list it.
   *
   * @returns `{ operationId, what, conditional }` per row
   */
  table(): Json[] {
    const { log } = this.deps;
    log.debug("Entering DualControl.table().");
    const out = HELD.map(function (one: HeldRow) {
      return { operationId: one.operationId, what: one.what,
               conditional: typeof one.when === 'function' };
    });
    log.debug("Leaving DualControl.table(). " + out.length);
    return out;
  }

  /**
   * The row that holds this act, when two-person approval is on where it
   * applies and the row's condition holds for this body. THE ADDRESS DOES NOT
   * DECIDE IT (#3174): the settings read are those of the realm that would
   * hold the act (`holderOf()`) and of the one it is about (`subjectOf()`), so
   * a service-wide act is held by the service's setting at the address of a
   * realm that turned its own off, too. So is any act a service administrator
   * asks for there; that realm's own administrators follow its setting alone.
   *
   * @param act - the act, as `holderOf()` takes it, its body as the schema
   *   passed it
   * @returns the row, or null when the act runs at once
   */
  heldRowFor(act: Json): HeldRow | null {
    const { log } = this.deps;
    log.debug("Entering DualControl.heldRowFor(). " + act.operationId);
    const row = this.rowOf(act.operationId);
    if (!row) {
      log.debug("Leaving DualControl.heldRowFor(). Not a held act.");
      return null;
    }
    const subject = this.subjectOf(act);
    if (!this.on(this.holderOf(act)) && !(subject && this.on(subject))) {
      log.debug("Leaving DualControl.heldRowFor(). Off.");
      return null;
    }
    const held = this.conditionHolds(row, act.body);
    log.debug("Leaving DualControl.heldRowFor(). " + held);
    return held ? row : null;
  }

  // Whether a row's condition holds for this body.
  private conditionHolds(row: HeldRow, body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering DualControl.conditionHolds().");
    let held = true;
    if (typeof row.when === 'function') {
      try {
        held = !!row.when(body, this.rowContext());
      } catch (e) {
        // A condition that cannot be worked out holds the act: the control
        // fails closed, and the approver sees what was asked.
        log.debug("Caught in DualControl.conditionHolds(): " +
                  ((e && e.message) || e));
        held = true;
      }
    }
    log.debug("Leaving DualControl.conditionHolds(). " + held);
    return held;
  }

  // The settings that name a group a member of which is an administrator or
  // an Agent Supervisor (#3271), who releases from quarantine: the console
  // roles' (`common/roles.js`'s one list) and the supervisors'.
  private roleGroupSettings(): string[] {
    const { log } = this.deps;
    log.debug("Entering DualControl.roleGroupSettings().");
    log.debug("Leaving DualControl.roleGroupSettings().");
    return this.deps.loadRoles().CONSOLE_GROUP_SETTINGS
      .concat(SUPERVISOR_SETTING);
  }

  // Those a settings operation's body names, to set or to reset.
  private groupSettingsIn(body: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering DualControl.groupSettingsIn().");
    const named = SecurityOperations.settingsNamedIn(body);
    const out = this.roleGroupSettings().filter(function (key: string) {
      return named.indexOf(key) >= 0;
    });
    log.debug("Leaving DualControl.groupSettingsIn(). " + out.length);
    return out;
  }

  // The value a settings operation's body gives a setting it names; null
  // where it puts the setting back.
  private static valueFor(body: Json, key: string): string | null {
    log.debug("Entering DualControl.valueFor(). " + key);
    const b = body || {};
    const given = Object.prototype.hasOwnProperty.call(b, key) ? b[key]
      : (String(b.key || '').trim() === key ? b.value : undefined);
    const back = String(b.reset || '').trim() === key ||
      given === undefined || given === null;
    log.debug("Leaving DualControl.valueFor(). " + back);
    return back ? null : String(given).trim();
  }

  // Who is in the group of this name, in every realm: the settings that name
  // a console role's group have one value for them all. A digest, because a
  // group can be large and the row keeps it.
  private membersMark(group: string): string {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.membersMark().");
    const rbac = this.deps.loadRbac();
    const seen: Json[] = [];
    realms.list().forEach(function (realm: Json) {
      const members = rbac.membersOfGroupNamed(group, realm.id);
      if (members.length) {
        seen.push([realm.id, members]);
      }
    });
    log.debug("Leaving DualControl.membersMark(). " + seen.length);
    return stsCrypto.sha256Base64Url(JSON.stringify(seen));
  }

  // A request's basis as it stands now, in the realm it runs in; '' for an
  // act that has none, and null for one that cannot be read, which matches
  // nothing.
  private basisNow(row: Json): string | null {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering DualControl.basisNow(). " + row.operationId);
    const held = self.rowOf(row.operationId);
    let out: string | null = '';
    if (held && typeof held.basis === 'function') {
      const read = function (): string {
        log.debug("Entering read().");
        const basis = held.basis(row.body, self.rowContext());
        log.debug("Leaving read().");
        return basis;
      };
      try {
        out = row.realm ? realms.run(realms.get(row.realm), read) : read();
      } catch (e) {
        log.debug("Caught in DualControl.basisNow(): " +
                  ((e && e.message) || e));
        out = null;
      }
    }
    log.debug("Leaving DualControl.basisNow().");
    return out;
  }

  // Whether a request is still the act that was asked for. One held by a
  // release that recorded no basis is judged by its handler alone.
  private basisStands(row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering DualControl.basisStands(). " + row.id);
    const now = row.basis === undefined ? undefined : this.basisNow(row);
    const stands = now !== null && now === row.basis;
    log.debug("Leaving DualControl.basisStands(). " + stands);
    return stands;
  }

  // The settings an act writes at a realm's address that land on the whole
  // process all the same (`config.isProcessWide()`). A `reset` puts back that
  // one setting, whatever else its form carries.
  private processWrites(act: Json): string[] {
    const { log, config, realms } = this.deps;
    log.debug("Entering DualControl.processWrites().");
    const row = this.rowOf(act.operationId);
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    if (!row || !row.settings || here === realms.DEFAULT_ID) {
      log.debug("Leaving DualControl.processWrites(). Not at a realm.");
      return [];
    }
    const reset = String((act.body && act.body.reset) || '').trim();
    const out = (reset ? [reset]
      : SecurityOperations.settingsNamedIn(act.body)).filter(
      function (key: string): boolean {
        return config.isProcessWide(key);
      });
    log.debug("Leaving DualControl.processWrites(). " + out.length);
    return out;
  }

  /**
   * An act's body without the process-wide settings a section's Save posts back
   * as they stand: they change nothing, and stored with a held act they would
   * be written again, as they were, when it is approved.
   *
   * @param act - the act, as `holderOf()` takes it
   * @returns the body to hold; the act's own when there is nothing to leave out
   */
  bodyToHold(act: Json): Json {
    const { log, config } = this.deps;
    log.debug("Entering DualControl.bodyToHold(). " + act.operationId);
    if (act.operationId !== 'setSettings') {
      log.debug("Leaving DualControl.bodyToHold(). As it is.");
      return act.body;
    }
    const body = Object.assign({}, act.body);
    const known = config.SETTINGS;
    this.processWrites(act).forEach(function (key: string): void {
      const setting = known.filter(function (one: Json) {
        return one.key === key;
      })[0];
      if (setting && Object.prototype.hasOwnProperty.call(body, key) &&
          (String(body[key]) === String(config.text(key)) ||
           configDump.isEchoOfMask(config.describe(setting), body[key]))) {
        delete body[key];
      }
    });
    log.debug("Leaving DualControl.bodyToHold().");
    return body;
  }

  /**
   * Why an act cannot be asked for in one request, or '' (#3174): it changes a
   * realm's own two-person approval, which that realm's administrators have a
   * say in, and a setting of the whole service, which they have none in.
   * Neither roster could decide both, and left to the service's alone the
   * second would carry the first past the realm.
   *
   * @param act - the act, as `holderOf()` takes it
   * @returns the sentence, or ''
   */
  splitProblem(act: Json): string {
    const { log, config } = this.deps;
    log.debug("Entering DualControl.splitProblem(). " + act.operationId);
    const wide = this.processWrites(act);
    const row = this.rowOf(act.operationId);
    // What is the realm's own: its control and its Agent Supervisors. A
    // change of the group that holds a console role is the service's (#3279).
    // A realm that asks no second administrator (#3670) holds nothing, so
    // there is nothing to carry past it; the service's own writes are the
    // default realm's, whose mode is asked too.
    const refused = wide.length > 0 && !!row && this.on('') &&
      this.asksSecondAdministrator({ also: this.deps.realms.DEFAULT_ID }) &&
      (controlWrite(act.operationId, act.body) ||
       this.rowContext().groupSettingsChanged(act.body).some(
         function (key: string): boolean {
           return !config.isProcessWide(key);
         }));
    log.debug("Leaving DualControl.splitProblem(). " + refused);
    return refused ? 'This changes the realm\'s two-person approval, or its ' +
      'Agent Supervisors, and ' + wide.slice(0, 5).join(', ') +
      ', which belongs to the whole service. ' +
      'Send the two in separate requests.' : '';
  }

  /**
   * THE REALM THAT HOLDS AN ACT AND WHOSE ADMINISTRATORS DECIDE IT (#3174):
   * the realm it was asked in, unless the act reaches past that realm
   * (`reachesPast()`), and then the default realm, whose roster is the
   * service's.
   *
   * SO IS A SERVICE ADMINISTRATOR'S ACT AT A REALM THAT TURNED THE CONTROL
   * OFF, WHILE THE SERVICE'S IS ON (rcbj on #3174): the realm opted its own
   * administrators out and not the service's, who would otherwise get round
   * their own control by asking at its address. It is held as the same act
   * asked for from the default realm is, and that realm has no say in it.
   *
   * @param act - `{ operationId, route, action, body, realm, requester }`:
   *   `realm` the other realm the act runs in, or '', and `requester` who
   *   asked, with their realm
   * @returns the realm's id
   */
  holderOf(act: Json): string {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.holderOf(). " + act.operationId);
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const service = this.reachesPast(act) ||
      (here !== realms.DEFAULT_ID && this.askedFromOutside(act) &&
       !this.on(here) && this.on(realms.DEFAULT_ID));
    log.debug("Leaving DualControl.holderOf(). " + service);
    return service ? realms.DEFAULT_ID : here;
  }

  // Whether somebody other than this realm's own administrator asked: a
  // service administrator, or a caller whose realm is not known, who is taken
  // for one so that the stricter setting holds the act.
  private askedFromOutside(act: Json): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.askedFromOutside().");
    const from = String((act.requester && act.requester.realm) || '');
    log.debug("Leaving DualControl.askedFromOutside(). " + from);
    return from !== String(realms.currentId() || realms.DEFAULT_ID);
  }

  /**
   * Whether an act reaches past the realm it is asked in: a page, action or
   * setting `admin_scope.ts` refuses that realm's own administrators, or
   * another realm. Held in the realm asked in, an administrator who could not
   * ask for such an act could approve it, and a realm with nobody in it would
   * let it run at once by the single-administrator rule.
   *
   * A reset of every setting names none, and clears more for a service
   * administrator than for the realm's own (#3175), so who asked decides.
   *
   * @param act - the act, as `holderOf()` takes it, or a stored request
   * @returns true when only the service's administrators could ask for it
   */
  reachesPast(act: Json): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.reachesPast(). " + act.operationId);
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const row = this.rowOf(act.operationId);
    const other = row && row.alsoIn ? row.alsoIn(act.body) : '';
    const page = String(act.route || '').replace(/^\/admin-api/, '/admin')
      .replace(/\/:action$/, '');
    const past = here !== realms.DEFAULT_ID &&
      (!!act.realm || (!!other && other !== here) ||
       (act.operationId === 'resetAllSettings' &&
        this.askedFromOutside(act)) ||
       !!this.deps.loadAdminScope().refusalFor(
         { authority: 'realm', identityRealm: here }, page,
         Object.assign({}, act.body, { action: act.action })));
    log.debug("Leaving DualControl.reachesPast(). " + past);
    return past;
  }

  // The realm, other than the default one, whose own business an act is: the
  // one a run or the body names, or the one whose settings it writes. A REALM
  // ALWAYS HAS A SAY IN ITS OWN SETTINGS (rcbj on #3174), a service-only one
  // written with them included: or adding one would let a lone service
  // administrator turn the realm's control off alone. '' for an act on the
  // service, such as re-keying the Root or a setting no realm holds a value of
  // its own for (`processWrites()`), wherever it was asked: a realm's
  // administrators never decide those.
  private subjectOf(act: Json): string {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.subjectOf(). " + act.operationId);
    const row = this.rowOf(act.operationId);
    const named = String(act.realm ||
                         (row && row.alsoIn ? row.alsoIn(act.body) : '') || '');
    let out = named;
    if (!named && row && row.settings && !this.processWrites(act).length) {
      out = String(realms.currentId() || '');
    }
    log.debug("Leaving DualControl.subjectOf(). " + out);
    return out === realms.DEFAULT_ID ? '' : out;
  }

  /**
   * THE SECOND ROSTER (rcbj on #3174): an act held in the default realm that
   * is one realm's own business, where that realm's own setting is on, is
   * decided by either realm's administrators. Without theirs, a service with
   * one administrator would run it at once though the realm has several.
   *
   * @param act - the act, as `holderOf()` takes it, or a stored request
   * @returns the other realm whose administrators may decide it, or ''
   */
  alsoDecides(act: Json): string {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.alsoDecides(). " + act.operationId);
    const subject = this.subjectOf(act);
    const out = subject && subject !== this.holderOf(act) &&
      realms.get(subject) && this.on(subject) ? subject : '';
    log.debug("Leaving DualControl.alsoDecides(). " + out);
    return out;
  }

  // The requests held in the default realm that this realm's administrators
  // may decide too.
  private sharedRows(): Json[] {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering DualControl.sharedRows().");
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const out = here === realms.DEFAULT_ID ? []
      : realms.run(realms.get(realms.DEFAULT_ID), function () {
        return self.rows().filter(function (row: Json) {
          return row.also === here;
        }).map(function (row: Json) {
          return self.get(row.id);
        }).filter(Boolean);
      });
    log.debug("Leaving DualControl.sharedRows(). " + out.length);
    return out;
  }

  /**
   * The realm a request is held in, for somebody at this realm's address: the
   * default realm for one held there that this realm may decide too. Every
   * decision runs there, on the one row and its one claim.
   *
   * @param id - the request
   * @returns the realm's id; this one when the request is not found
   */
  homeOf(id: string): string {
    const { log, realms, requests } = this.deps;
    log.debug("Entering DualControl.homeOf().");
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const shared = !requests.get(String(id || '')) &&
      this.sharedRows().some(function (row: Json) {
        return row.id === id;
      });
    log.debug("Leaving DualControl.homeOf(). " + shared);
    return shared ? realms.DEFAULT_ID : here;
  }

  /**
   * The held operation a Run now amounts to (#3174): what the table's acts
   * queue, asked for at the scheduler. It is held as that operation, so an
   * approver sees the act itself and it runs through its own handler.
   *
   * @param jobId - the job
   * @param params - the run's params, as `SchedulerAdmin.readRun()` read them
   * @returns `{ operationId, route, action, body }`, or null for a job no
   *   held act queues
   */
  actOfRun(jobId: string, params: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering DualControl.actOfRun(). " + jobId);
    let act: Json | null = null;
    HELD.forEach(function (one: HeldRow): void {
      const body = one.run && one.run.job === jobId && !act
        ? one.run.body(params) : null;
      if (body) {
        act = { operationId: one.operationId, route: one.run.route,
                action: one.run.action, body: body };
      }
    });
    log.debug("Leaving DualControl.actOfRun(). " + !!act);
    return act;
  }

  // What a predicate reads besides the body.
  private rowContext(): RowContext {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering DualControl.rowContext().");
    log.debug("Leaving DualControl.rowContext().");
    return {
      onIn: function (realmId: string): boolean {
        return self.on(realmId);
      },
      holders: function (rosterRole: string): string[] {
        return self.holders(rosterRole);
      },
      // The name as given, for a group that is not there to be read, and
      // the one the directory resolves it to.
      isRoleGroup: function (group: string): boolean {
        log.debug("Entering isRoleGroup().");
        const answer = !!this.rolesOfGroup(group);
        log.debug("Leaving isRoleGroup(). " + answer);
        return answer;
      },
      rolesOfGroup: function (group: string): string {
        log.debug("Entering rolesOfGroup().");
        const rbac = self.deps.loadRbac();
        const realm = self.deps.realms.currentId();
        const names: string[] = rbac.namesOfGroup(group, realm);
        // The settings too: one group may be named by several.
        const held = rbac.rolesOfGroupNamed(group, realm).concat(
          self.roleGroupSettings().filter(function (key: string) {
            const named = String(config.value(key) || '').trim();
            return !!named && names.some(function (name: string): boolean {
              return SecurityOperations.sameName(name, named);
            });
          }));
        log.debug("Leaving rolesOfGroup(). " + held.length);
        return held.sort().join(' ');
      },
      groupSettingsChanged: function (body: Json): string[] {
        log.debug("Entering groupSettingsChanged().");
        const out = self.groupSettingsIn(body).filter(function (key: string) {
          const to = DualControl.valueFor(body, key);
          return to === null ||
            to !== String(config.value(key) || '').trim();
        });
        log.debug("Leaving groupSettingsChanged(). " + out.length);
        return out;
      },
      // On as it stands, and off by what is written or left. A section saved
      // with it as it was changes nothing.
      endsScimProtection: function (body: Json, realmId: string): boolean {
        log.debug("Entering endsScimProtection().");
        const realm = realmId ? self.deps.realms.get(realmId) : null;
        const ends = function (): boolean {
          log.debug("Entering ends().");
          const to = DualControl.valueFor(body, SCIM_SETTING);
          log.debug("Leaving ends().");
          return config.value(SCIM_SETTING) !== false &&
            !readsOn(to === null ? config.fallbackText(SCIM_SETTING) : to);
        };
        const answer = SecurityOperations.settingsNamedIn(body)
          .indexOf(SCIM_SETTING) >= 0 &&
          (realm ? self.deps.realms.run(realm, ends) : ends());
        log.debug("Leaving endsScimProtection(). " + answer);
        return answer;
      },
      groupSettingsBasis: function (body: Json, all: boolean): string {
        log.debug("Entering groupSettingsBasis().");
        const keys = all ? self.roleGroupSettings()
          : self.groupSettingsIn(body);
        const out = keys.map(function (key: string) {
          const now = String(config.value(key) || '').trim();
          const to = all ? null : DualControl.valueFor(body, key);
          const next = to === null ? String(config.fallbackText(key)).trim()
            : to;
          return [key, now, next,
                  next === now ? '' : self.membersMark(next)];
        });
        log.debug("Leaving groupSettingsBasis(). " + out.length);
        return out.length ? JSON.stringify(out) : '';
      },
      realmGroupBasis: function (body: Json): string {
        log.debug("Entering realmGroupBasis().");
        const ctx = this;
        const realm = self.deps.realms.get(String((body || {}).id || ''));
        // One that is not there changes nothing, and its handler says so.
        const out = !realm ? '' : self.deps.realms.run(realm, function () {
          return ctx.groupSettingsChanged(body).some(function (key: string) {
            return !config.isProcessWide(key);
          }) ? ctx.groupSettingsBasis(body, false) : '';
        });
        log.debug("Leaving realmGroupBasis(). " + !!out);
        return out;
      },
      // The realm is read as `PkiAdmin.scopeFrom()` reads it.
      endsSigningKey: function (body: Json): boolean {
        log.debug("Entering endsSigningKey().");
        const b = body || {};
        const asked = String(b.scope || '').trim();
        const scope = asked && asked !== 'default' ? asked
          : String(self.deps.realms.currentId() || self.deps.realms
            .DEFAULT_ID);
        const serial = String(b.serialHex || '').trim();
        // `true`: a certificate that cannot be read throws, and the act is
        // held, rather than being taken for one that signs nothing.
        const slotOf = self.deps.loadSigningRotation()
          .signingSlotForSerial(scope, serial, true);
        const ends = slotOf
          ? slotOf.role !== 'retired' ||
            String(b.reason || '').trim() === 'keyCompromise'
          : scope.charAt(0) !== '*' &&
            !!self.deps.loadCredentialSigner().liveForSerial(scope, serial);
        log.debug("Leaving endsSigningKey(). " + ends);
        return ends;
      }
    };
  }

  /**
   * The people who hold a console roster role in the ambient realm, by the
   * name they sign in as. Applications and groups are not people and are not
   * counted: an approval is a person's.
   *
   * @param rosterRole - `write` or `security`
   * @returns the usernames, each once
   */
  holders(rosterRole: string): string[] {
    const { log } = this.deps;
    log.debug("Entering DualControl.holders(). " + rosterRole);
    const out: string[] = [];
    try {
      // The realm by name: unnamed, the roster is the service's (#3174).
      const roster = this.deps.loadRbac()
        .rosterFor(rosterRole, this.deps.realms.currentId());
      const members = (roster && roster.members || [])
        .concat(roster && roster.claimed || []);
      members.forEach(function (one: Json) {
        const name = String((one && one.username) || '').trim();
        const kind = String((one && one.kind) || '');
        if (one && one.present !== false && name &&
            kind !== 'application' && kind !== 'group' &&
            out.indexOf(name) < 0) {
          out.push(name);
        }
      });
    } catch (e) {
      log.debug("Caught in DualControl.holders(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving DualControl.holders(). " + out.length);
    return out;
  }

  // The people who could decide an act held here, over both rosters that may:
  // this realm's and the default realm's, whose administrators may act in
  // every realm, or `also`'s for an act held in the default realm. A namesake
  // of the requester is left out of each, as `mayDecide()` refuses them one
  // to decide. EXCEPT for a requester from a realm that is neither: leaving
  // out their namesake could find nobody left, and run the act.
  private decidersOf(authority: string, caller: Caller | null,
                     also: string): string[] {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering DualControl.decidersOf(). " + authority);
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const rosters = [here, here === realms.DEFAULT_ID ? also
      : realms.DEFAULT_ID].filter(Boolean);
    const from = String((caller && caller.realm) || '');
    const who = caller && (!from || rosters.indexOf(from) >= 0)
      ? caller.name : '';
    const out: string[] = [];
    rosters.forEach(function (id: string) {
      const realm = realms.get(id);
      const names = id === here ? self.approversOf(authority, who)
        : (realm ? realms.run(realm, function () {
          return self.approversOf(authority, who);
        }) : []);
      out.push(...names);
    });
    log.debug("Leaving DualControl.decidersOf(). " + out.length);
    return out;
  }

  /**
   * The people of this realm's roster who could decide a request needing an
   * authority, the requester left out.
   *
   * @param authority - `ADMIN_WRITE` or `SECURITY_ADMIN`
   * @param requester - the requester's name, or '' to leave nobody out
   * @returns the usernames
   */
  approversOf(authority: string, requester: string): string[] {
    const { log } = this.deps;
    log.debug("Entering DualControl.approversOf(). " + authority);
    const role = AUTHORITY_ROSTER[authority] || 'write';
    const who = String(requester || '').trim().toLowerCase();
    // A DECISION IS A WRITE: `POST /admin-api/approvals/approve` passes the
    // gate on admin:write, so a Security Administrator who does not also
    // hold Admin Write could not reach it, and is not counted as somebody
    // who could decide.
    const writers = role === 'write' ? null
      : this.holders('write').map(function (one: string) {
        return one.toLowerCase();
      });
    const out = this.holders(role).filter(function (one: string) {
      return one.toLowerCase() !== who &&
             (!writers || writers.indexOf(one.toLowerCase()) >= 0);
    });
    log.debug("Leaving DualControl.approversOf(). " + out.length);
    return out;
  }

  /**
   * Whether an act a row of `REFUSED` names is refused, because a second
   * administrator's approval would really be needed for it here: not when
   * the act runs on one administrator's word (`runsOnOneWord()`, #3670), in
   * development mode or while nobody else could decide it. `hold()` asks it
   * after both of those, so today it answers yes wherever it is asked; it is
   * the one question a refusal that stands in for a hold puts.
   *
   * @param spec - the act, as `hold()` takes it
   * @param approvers - who else could decide it
   * @returns true when it is refused
   */
  private refusesForSecond(spec: Json, approvers: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering DualControl.refusesForSecond().");
    const out = !this.runsOnOneWord(spec, approvers);
    log.debug("Leaving DualControl.refusesForSecond(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE HOLD
  // -------------------------------------------------------------------------
  /**
   * Holds an act for a second administrator, or says why it runs at once.
   *
   * @param spec - `{ row, operationId, route, action, body, caller,
   *   authority, realm, also, where }`: the table's row, the operation, its
   *   route and action, the validated body, the gate's caller, the role the
   *   act needed, the realm it runs in when that is not this one, the other
   *   realm whose administrators may decide it (`alsoDecides()`), and how the
   *   approver is told where it runs
   * @returns `{ held: true, request }` for a stored request, `{ held: false,
   *   why, code }` for an act that runs at once, or `{ held: false, refused:
   *   true, errors, code }` when it can be neither held nor run
   */
  hold(spec: Json): Json {
    const { log, audit, requests } = this.deps;
    const self = this;
    log.debug("Entering DualControl.hold(). " + spec.operationId);
    const caller: Caller | null = spec.caller || null;
    const authority = String(spec.authority || 'ADMIN_WRITE');
    // DEVELOPMENT MODE ASKS NOBODY ELSE (#3670, rcbj 2026-12-30): the act
    // runs on its one administrator's word, before the REFUSED rows too,
    // since what they refuse is replaced by an act that is not held now.
    if (!self.asksSecondAdministrator(spec)) {
      self.recordProceeded(spec, 'STS-ADMIN-1161',
                           'the realm is in development mode, which asks ' +
                           'no second administrator');
      log.debug("Leaving DualControl.hold(). Development mode.");
      return { held: false, code: 'STS-ADMIN-1161' };
    }
    // THE OPEN GATE (development's `adminApi.authRequired` off) names nobody,
    // so there are no two administrators to tell apart: the act runs, and
    // the row says so.
    if (!caller || !caller.name) {
      self.recordProceeded(spec, 'STS-ADMIN-0977',
                           'the management API named no caller');
      log.debug("Leaving DualControl.hold(). No caller.");
      return { held: false, code: 'STS-ADMIN-0977' };
    }
    // THE SINGLE-ADMINISTRATOR RULE (the header).
    const approvers = self.decidersOf(authority, caller,
                                      String(spec.also || ''));
    if (approvers.length < 1) {
      self.recordProceeded(spec, 'STS-ADMIN-0976',
                           'nobody but the requester holds ' + authority);
      log.debug("Leaving DualControl.hold(). Nobody else could decide.");
      return { held: false, code: 'STS-ADMIN-0976' };
    }
    // Another administrator could decide it, so it does not run (REFUSED).
    if (spec.row && spec.row.instead &&
        self.refusesForSecond(spec, approvers)) {
      const code = String(spec.row.code || 'STS-ADMIN-1142');
      audit.audit({ action: 'admin.dual-control.held', category: 'admin',
                    actor: caller.name, errorCode: code,
                    target: spec.operationId, outcome: 'refused',
                    detail: { operation: spec.operationId } });
      log.debug("Leaving DualControl.hold(). Refused for another act.");
      return { held: false, refused: true, code: code,
               errors: [String(spec.row.refusal ||
                        'Two-person approval is on, and this would give ' +
                        'somebody a role that it holds.') + ' ' +
                        spec.row.instead] };
    }
    const pending = self.pendingCount();
    if (pending >= MAX_PENDING) {
      audit.audit({ action: 'admin.dual-control.held', category: 'admin',
                    actor: caller.name, errorCode: 'STS-ADMIN-0975',
                    target: spec.operationId, outcome: 'refused',
                    detail: { operation: spec.operationId,
                              pending: pending } });
      log.debug("Leaving DualControl.hold(). Too many pending.");
      return { held: false, refused: true, code: 'STS-ADMIN-0975',
               errors: ['This realm already holds ' + pending +
                        ' acts waiting for a second administrator. Decide ' +
                        'or withdraw some on /admin/approvals first.'] };
    }
    const now = self.nowS();
    const row: Json = {
      id: ID_PREFIX + stsCrypto.randomToken(128),
      status: 'pending',
      operationId: String(spec.operationId),
      what: String((spec.row && spec.row.what) || spec.operationId) +
        self.describedBy(spec) + String(spec.where || ''),
      // The realm it runs in, when it is not the one that holds it.
      realm: String(spec.realm || ''),
      // The other realm whose administrators may decide it.
      also: String(spec.also || ''),
      route: String(spec.route || ''),
      action: String(spec.action || ''),
      body: spec.body && typeof spec.body === 'object'
        ? JSON.parse(JSON.stringify(spec.body)) : {},
      requester: {
        kind: String(caller.kind || 'person'),
        name: String(caller.name),
        sub: String(caller.sub || ''),
        clientId: String(caller.clientId || ''),
        realm: String(caller.realm || '')
      },
      authority: authority,
      approvers: approvers.length,
      createdAt: now,
      expiresAt: now + self.lifetimeS(),
      keepUntil: now + self.lifetimeS() + RETENTION_S
    };
    row.basis = self.basisNow(row);
    requests.set(row.id, row);
    audit.audit({ action: 'admin.dual-control.held', category: 'admin',
                  actor: row.requester.name, target: row.id,
                  summary: row.what + ' is held for a second administrator ' +
                           '(' + row.operationId + ').',
                  detail: { request: row.id, operation: row.operationId,
                            authority: authority,
                            expiresAt: row.expiresAt } });
    log.debug("Leaving DualControl.hold(). " + row.id);
    return { held: true, request: self.viewOf(row) };
  }

  /**
   * WHETHER AN ACT WAITS FOR A SECOND ADMINISTRATOR AT ALL (#3670):
   * `mode.asksSecondAdministrator()`, in every realm the act touches — the
   * ambient one that holds it, the one it runs in and the other one whose
   * administrators may decide it — since the mode is a realm's own. Any one
   * of them in product holds it, so a development realm cannot carry a
   * product realm's act past its control.
   *
   * @param spec - `hold()`'s spec: `realm` and `also` as it takes them
   * @returns true when the act waits
   */
  asksSecondAdministrator(spec: Json): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering DualControl.asksSecondAdministrator().");
    const mode = this.deps.loadMode();
    const here = String(realms.currentId() || realms.DEFAULT_ID);
    const others = [String((spec && spec.realm) || ''),
      String((spec && spec.also) || '')].filter(function (id: string) {
      return !!id && id !== here;
    });
    let out = mode.asksSecondAdministrator() === true;
    others.forEach(function (id: string) {
      const realm = realms.get(id);
      // A realm that is not there is read as product: the act waits.
      out = out || !realm || realms.run(realm, function () {
        return mode.asksSecondAdministrator() === true;
      });
    });
    log.debug("Leaving DualControl.asksSecondAdministrator(). " + out);
    return out;
  }

  /**
   * WHETHER A TWO-PERSON ACT RUNS ON ONE ADMINISTRATOR'S WORD (#3670): in
   * development mode (`asksSecondAdministrator()` says no for every realm
   * the act touches), or while nobody but the requester could decide it, as
   * in the default realm of a fresh configuration (`approvers` empty, the
   * single-administrator rule). `hold()` asks the two halves apart, because
   * each is recorded under its own code; a path that only needs the answer,
   * such as a refusal that stands in for a hold, asks this.
   *
   * @param spec - the act, as `hold()` takes it
   * @param approvers - who besides the requester could decide it
   *   (`decidersOf()`)
   * @returns true when nobody else's approval is asked for
   */
  runsOnOneWord(spec: Json, approvers: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering DualControl.runsOnOneWord().");
    const out = !this.asksSecondAdministrator(spec) ||
      !approvers || approvers.length < 1;
    log.debug("Leaving DualControl.runsOnOneWord(). " + out);
    return out;
  }

  // What a held act's row tells the approver of it beside its `what`; ''
  // where it says nothing more, or cannot be read.
  private describedBy(spec: Json): string {
    const { log } = this.deps;
    log.debug("Entering DualControl.describedBy().");
    let out = '';
    try {
      const row = spec.row as HeldRow | undefined;
      out = row && typeof row.describe === 'function'
        ? String(row.describe(spec.body || {}) || '') : '';
    } catch (e) {
      // The act is held on its basis either way: the text is only shown.
      log.debug("Caught in DualControl.describedBy(): " +
        ((e && (e as Error).message) || e));
      out = '';
    }
    log.debug("Leaving DualControl.describedBy(). " + out.length);
    return out;
  }

  // The audit row of an act that ran because nobody else could decide it.
  private recordProceeded(spec: Json, code: string, why: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering DualControl.recordProceeded(). " + code);
    audit.audit({ action: 'admin.dual-control.proceeded', category: 'admin',
                  actor: String((spec.caller && spec.caller.name) || ''),
                  target: String(spec.operationId || ''),
                  errorCode: code, outcome: 'success',
                  summary: String(spec.operationId) + ' ran without a ' +
                           'second administrator: ' + why + '.',
                  detail: { operation: spec.operationId,
                            authority: spec.authority } });
    log.debug("Leaving DualControl.recordProceeded().");
  }

  // -------------------------------------------------------------------------
  // READS
  // -------------------------------------------------------------------------
  /**
   * One request, its deadline applied: a pending one past it is ANSWERED as
   * expired here, whenever the job last ran. The job writes it, under the
   * request's claim: a read that wrote it could end a request somebody was
   * approving.
   *
   * @param id - the request's id
   * @returns the stored row, or a copy of it that reads expired, or null
   */
  get(id: string): Json {
    const { log, requests } = this.deps;
    log.debug("Entering DualControl.get(). " + id);
    const key = String(id || '');
    const row = key.indexOf(ID_PREFIX) === 0 ? requests.get(key) : null;
    if (row && this.due(row)) {
      log.debug("Leaving DualControl.get(). Past its deadline.");
      return Object.assign({}, row, { status: 'expired',
        decidedAt: row.expiresAt, reason: 'it reached its deadline' });
    }
    log.debug("Leaving DualControl.get(). " + !!row);
    return row || null;
  }

  /**
   * Every request this realm holds, and those of the default realm it may
   * decide too, newest first, pending ones first.
   *
   * @returns the views
   */
  list(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DualControl.list().");
    const out = self.rows().map(function (row: Json) {
      return self.get(row.id);
    }).filter(Boolean).concat(self.sharedRows()).sort(
      function (a: Json, b: Json) {
      const pa = a.status === 'pending' ? 0 : 1;
      const pb = b.status === 'pending' ? 0 : 1;
      return pa - pb || Number(b.createdAt) - Number(a.createdAt);
    }).map(function (row: Json) {
      return self.viewOf(row);
    });
    log.debug("Leaving DualControl.list(). " + out.length);
    return out;
  }

  /**
   * A request as the console and the API show it: the body with its secret
   * members masked.
   *
   * @param row - the stored row
   * @returns the view
   */
  viewOf(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering DualControl.viewOf().");
    const body: Json = {};
    Object.keys(row.body || {}).forEach(function (key: string) {
      const value = row.body[key];
      body[key] = SECRET_MEMBER.test(key) && value !== '' &&
                  value !== undefined && value !== null
        ? '(withheld)'
        : (typeof value === 'string' && value.length > 400
          ? value.slice(0, 400) + '…' : value);
    });
    const out: Json = {
      id: row.id, status: row.status, operationId: row.operationId,
      what: row.what, action: row.action, body: body,
      requester: row.requester.name, authority: row.authority,
      createdAt: DualControl.instant(row.createdAt),
      expiresAt: DualControl.instant(row.expiresAt)
    };
    if (row.decidedBy) {
      out.decidedBy = row.decidedBy;
    }
    if (row.decidedAt) {
      out.decidedAt = DualControl.instant(row.decidedAt);
    }
    if (row.reason) {
      out.reason = row.reason;
    }
    if (row.outcome) {
      out.outcome = row.outcome;
    }
    log.debug("Leaving DualControl.viewOf().");
    return out;
  }

  /**
   * What `/admin/mode` and `GET /admin-api/approvals` say about the control
   * in this realm: on or off, how many people hold each authority, and
   * whether it is in force.
   *
   * @returns `{ on, lifetimeHours, authorities, inForce, why }`
   */
  state(): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DualControl.state().");
    const on = self.on('');
    // Development mode asks no second administrator (#3670). The default
    // realm's own may still be product: an act that reaches the service is
    // held there, and the wording says so.
    const asks = self.asksSecondAdministrator({});
    const serviceAsks = !asks && self.on(self.deps.realms.DEFAULT_ID) &&
      self.asksSecondAdministrator({ also: self.deps.realms.DEFAULT_ID });
    const authorities = Object.keys(AUTHORITY_ROSTER).map(function (a) {
      const holders = self.decidersOf(a, null, '');
      return { authority: a, holders: holders.length,
               inForce: on && asks && holders.length >= 2 };
    });
    const tokenRequired =
      self.deps.loadMode().valueInForce('adminApi.authRequired') === true;
    const inForce = on && asks && tokenRequired &&
      authorities.every(function (one) {
        return one.inForce;
      });
    const service = !on && self.on(self.deps.realms.DEFAULT_ID);
    const why = !on
      ? (service
        ? 'Off for this realm\'s own administrators, whose acts run when ' +
          'they ask. It is on for the service, so an act a service ' +
          'administrator asks for here waits in the default realm.'
        : 'Off: every act runs when its administrator asks.')
      : (!asks
        ? 'On, but not in force: this realm is in development mode, ' +
          'which asks no second administrator, so every act runs when ' +
          'its administrator asks, with an audit row saying nobody else ' +
          'approved it.' + (serviceAsks
            ? ' The default realm is in product mode, so an act that ' +
              'reaches past this realm to the service still waits there ' +
              'for a second administrator.'
            : '')
        : (!tokenRequired
          ? 'On, but not in force: adminApi.authRequired is off, so the ' +
            'management API names no administrator and every act runs, ' +
            'with an audit row saying nobody approved it.'
          : (inForce
            ? 'In force: a held act waits for a second administrator.'
            : 'On, but fewer than two people hold ' +
              authorities.filter(function (one) {
                return !one.inForce;
              }).map(function (one) {
                return one.authority;
              }).join(' and ') + ': an act needing that authority runs ' +
              'without a second approver, with an audit row saying so, ' +
              'so that the realm cannot be locked out.')));
    log.debug("Leaving DualControl.state(). " + inForce);
    return { on: on, lifetimeHours: Math.round(self.lifetimeS() / 3600),
             authorities: authorities, inForce: inForce, why: why,
             pending: self.pendingCount() +
               self.sharedRows().filter(function (row: Json) {
                 return row.status === 'pending';
               }).length };
  }

  // -------------------------------------------------------------------------
  // THE DECISIONS
  // -------------------------------------------------------------------------
  /**
   * Checks that a caller may decide a request: a person, not the requester,
   * holding the authority the act needed. Writes the refusal's audit row.
   *
   * @param row - the pending row
   * @param caller - the gate's caller
   * @param verb - `approve` or `refuse`
   * @returns null when they may, or `{ ok: false, errors, errorCode }`
   */
  private mayDecide(row: Json, caller: Caller | null, verb: string): Json {
    const { log, audit } = this.deps;
    log.debug("Entering DualControl.mayDecide(). " + verb);
    let code = '';
    let why = '';
    const name = String((caller && caller.name) || '');
    if (!caller || !name || caller.kind !== 'person') {
      code = 'STS-ADMIN-0972';
      why = 'Only a person signed in to the console or holding a person\'s ' +
            'access token may ' + verb + ' a held act; this caller is ' +
            (name ? 'an application' : 'nobody') + '.';
    } else if (name.toLowerCase() === String(row.requester.name)
                 .toLowerCase() ||
               (caller.sub && row.requester.sub &&
                String(caller.sub) === String(row.requester.sub))) {
      code = 'STS-ADMIN-0971';
      why = 'You asked for this act, so you cannot ' + verb + ' it: a ' +
            'second, different administrator must. You may withdraw it.';
    } else if ((caller.roles || []).indexOf(row.authority) < 0) {
      code = 'STS-ADMIN-0973';
      why = 'Deciding this act needs ' + row.authority + ', the authority ' +
            'the act itself needs, and this token does not carry it.';
    }
    if (!code) {
      log.debug("Leaving DualControl.mayDecide(). Yes.");
      return null;
    }
    audit.audit({ action: 'admin.dual-control.decision-refused',
                  category: 'admin', actor: name, target: row.id,
                  errorCode: code,
                  detail: { request: row.id, operation: row.operationId,
                            verb: verb } });
    log.debug("Leaving DualControl.mayDecide(). " + code);
    return { ok: false, errors: [why], errorCode: code };
  }

  // A request that cannot be decided: unknown, or no longer pending.
  private undecidable(id: string, caller: Caller | null, verb: string): Json {
    const { log } = this.deps;
    log.debug("Entering DualControl.undecidable(). " + verb);
    const row = this.get(id);
    let out: Json = null;
    if (!row) {
      out = { ok: false, errorCode: 'STS-ADMIN-0970', status:
        HttpStatus.NOT_FOUND,
              errors: ['There is no held act ' + JSON.stringify(String(id)) +
                       ' in this realm.'] };
    } else if (row.status !== 'pending') {
      out = { ok: false, status: HttpStatus.CONFLICT,
              errorCode: row.status === 'expired' ? 'STS-ADMIN-0974'
                                                  : 'STS-ADMIN-0978',
              errors: [DualControl.decidedSentence(row, verb)] };
    }
    if (out) {
      this.recordRefusedDecision(id, caller, verb, out.errorCode);
    }
    log.debug("Leaving DualControl.undecidable(). " + !!out);
    return out ? { out: out } : { row: row };
  }

  // The audit row of a decision that was not taken.
  private recordRefusedDecision(id: string, caller: Caller | null,
                                verb: string, code: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering DualControl.recordRefusedDecision(). " + code);
    audit.audit({ action: 'admin.dual-control.decision-refused',
                  category: 'admin',
                  actor: String((caller && caller.name) || ''),
                  target: String(id), errorCode: code,
                  detail: { request: String(id), verb: verb } });
    log.debug("Leaving DualControl.recordRefusedDecision().");
  }

  /**
   * Says how a request was decided, to somebody who came to decide it too.
   *
   * @param row - the decided row
   * @param verb - what they asked for
   * @returns the sentence
   */
  static decidedSentence(row: Json, verb: string): string {
    log.debug("Entering DualControl.decidedSentence(). " + row.status);
    const by = row.decidedBy ? ' by ' + row.decidedBy : '';
    const how: Record<string, string> = {
      approved: 'was already approved' + by + ' and is being run',
      done: 'was already approved' + by + (row.outcome && row.outcome.run
        ? ' and was queued as run ' + row.outcome.run : ' and has run'),
      failed: 'was already approved' + by + ' and did not complete (' +
              String(row.reason || 'it failed') + ')',
      refused: 'was already refused' + by,
      withdrawn: 'was already withdrawn' + by,
      expired: 'is expired: it reached its deadline'
    };
    log.debug("Leaving DualControl.decidedSentence().");
    return 'This held act ' + (how[row.status] || 'is ' + row.status) +
           ', so it can no longer be ' +
           (verb === 'withdraw' ? 'withdrawn' : verb + 'd') + '.';
  }

  // -------------------------------------------------------------------------
  // THE ONE DECISION (#1590; the header)
  // -------------------------------------------------------------------------
  // Takes a request's claim: what makes this decision the only one, on every
  // node and in every cell. It outlives the longest the row can: the rest of
  // its wait, then its retention. Answers cluster_claims.js's own answer.
  private take(row: Json, verb: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering DualControl.take(). " + verb);
    const leftS = Math.max(0, Number(row.expiresAt) - this.nowS()) +
      RETENTION_S + CLAIM_SLACK_S;
    log.debug("Leaving DualControl.take().");
    return this.deps.loadClaims().claim({
      scope: CLAIM_SCOPE, value: row.id, ttlMs: leftS * 1000 });
  }

  // Gives a claim back: nothing was decided.
  private giveBack(handle: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering DualControl.giveBack().");
    log.debug("Leaving DualControl.giveBack().");
    return Promise.resolve(this.deps.loadClaims().release(handle));
  }

  /**
   * Takes the claim for a person's decision, or says why they cannot have it:
   * 409 when somebody decided first, saying how; 503 when the claim store
   * could not be asked, and nothing is decided.
   *
   * @param row - the pending row
   * @param caller - who decides
   * @param verb - `approve`, `refuse` or `withdraw`
   * @returns `{ handle, row }`, the row read again, or `{ out }`
   */
  private async claimDecision(row: Json, caller: Caller | null,
                              verb: string): Promise<Json> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DualControl.claimDecision(). " + verb);
    const won = await self.take(row, verb);
    if (won.ok) {
      // Read again: what this process held can have moved while it asked.
      const again = self.undecidable(row.id, caller, verb);
      if (again.out) {
        await self.giveBack(won.handle);
        log.debug("Leaving DualControl.claimDecision(). Decided already.");
        return { out: again.out };
      }
      log.debug("Leaving DualControl.claimDecision(). Won.");
      return { handle: won.handle, row: again.row };
    }
    if (won.reason !== 'used') {
      self.recordRefusedDecision(row.id, caller, verb, 'STS-ADMIN-0984');
      log.debug("Leaving DualControl.claimDecision(). No store.");
      return { out: self.notRecorded() };
    }
    const decided = await self.winnerOf(row.id);
    if (decided.status === 'pending') {
      self.recordRefusedDecision(row.id, caller, verb, 'STS-ADMIN-0983');
      log.debug("Leaving DualControl.claimDecision(). Under way.");
      return { out: { ok: false, status: HttpStatus.CONFLICT,
                      errorCode: 'STS-ADMIN-0983',
                      errors: ['Somebody else is deciding this held act at ' +
                               'this moment, so your decision was not ' +
                               'taken. Read it again to see how it was ' +
                               'decided.'] } };
    }
    const late = self.undecidable(row.id, caller, verb);
    if (!late.out) {
      // It reads pending again here: its decision has not arrived yet.
      self.recordRefusedDecision(row.id, caller, verb, 'STS-ADMIN-0983');
      log.debug("Leaving DualControl.claimDecision(). Not arrived.");
      return { out: { ok: false, status: HttpStatus.CONFLICT,
                      errorCode: 'STS-ADMIN-0983',
                      errors: ['Somebody else is deciding this held act at ' +
                               'this moment, so your decision was not ' +
                               'taken. Read it again to see how it was ' +
                               'decided.'] } };
    }
    log.debug("Leaving DualControl.claimDecision(). Somebody was first.");
    return { out: late.out };
  }

  // The refusal of a decision the store could not record.
  private notRecorded(): Json {
    const { log } = this.deps;
    log.debug("Entering DualControl.notRecorded().");
    log.debug("Leaving DualControl.notRecorded().");
    return { ok: false, status: HttpStatus.SERVICE_UNAVAILABLE,
             errorCode: 'STS-ADMIN-0984',
             errors: ['The decision could not be recorded, so nothing was ' +
                      'decided and nothing was run. Try again.'] };
  }

  // The row once the decision that came first can be read here: it commits
  // at another node, so a few short reads of the change log, each a step of
  // this one answer, stand between the claim and it.
  private async winnerOf(id: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering DualControl.winnerOf().");
    let row = this.get(id);
    for (let i = 0; row && row.status === 'pending' && i < WINNER_READS;
         i += 1) {
      await new Promise(function (resolve) {
        setTimeout(resolve, WINNER_READ_MS);
      });
      try {
        await this.deps.loadPersistence().syncNow();
      } catch (e) {
        // Not caught up: what is held is read, and the answer says so.
        log.debug("Caught in DualControl.winnerOf(): " +
                  ((e && e.message) || e));
      }
      row = this.get(id);
    }
    log.debug("Leaving DualControl.winnerOf().");
    return row || { status: 'gone' };
  }

  // Writes a row outside the caller's operation and waits for its commit.
  // Answers '' once another node can read it, or why it cannot.
  private async commitApart(row: Json): Promise<string> {
    const { log, requests } = this.deps;
    log.debug("Entering DualControl.commitApart(). " + row.status);
    let why = '';
    try {
      const store = this.deps.loadPersistence();
      // The wait is outside too: one made inside an open unit commits that
      // unit's rows before it has been decided.
      const results = await writeScope.independent(function () {
        requests.set(row.id, row);
        return store.commitThrough(store.writeGeneration());
      });
      const failed = (results || []).filter(function (one: Json) {
        return one && one.error;
      })[0];
      why = failed ? String(failed.error) : '';
    } catch (e) {
      log.debug("Caught in DualControl.commitApart(): " +
                ((e && e.message) || e));
      why = String((e && e.message) || e);
    }
    log.debug("Leaving DualControl.commitApart(). " + (why || 'Committed.'));
    return why;
  }

  // Runs the act in a unit of its own inside the approval's: an act that
  // FAILED (a 5xx, an exception) is undone whole while the record of it
  // stands; one that was REFUSED keeps what it wrote about its refusal, as
  // it would answering for itself (#1590, Q1).
  private async runAct(row: Json,
                       replay: (row: Json) => Promise<Json>): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering DualControl.runAct(). " + row.operationId);
    let answer: Json = null;
    try {
      await writeScope.unit('the held act ' + row.operationId,
                            async function () {
        answer = await replay(row);
        // STILL RUNNING past the time limit: nothing it wrote is undone,
        // because it may go on writing (`approve()`).
        if (answer && answer.timedOut) {
          return;
        }
        if (!answer || !(Number(answer.status) <
                         HttpStatus.INTERNAL_SERVER_ERROR)) {
          throw new Error('the act failed');
        }
      });
    } catch (e) {
      log.debug("Caught in DualControl.runAct(): " +
                ((e && e.message) || e));
      if (answer && answer.timedOut) {
        log.debug("Leaving DualControl.runAct(). Still running.");
        return answer;
      }
      if (!answer || Number(answer.status) < HttpStatus.BAD_REQUEST) {
        // It threw, or it succeeded and was rolled back with another
        // operation: its success is not what happened.
        answer = null;
      }
    }
    log.debug("Leaving DualControl.runAct().");
    return answer || { status: HttpStatus.INTERNAL_SERVER_ERROR,
      body: { ok: false, errors: ['The held act failed when it was run.'] } };
  }

  /**
   * Approves a held act and runs it: the stored operation, through the
   * handler `replay` calls, as the requester's act. The requester must still
   * hold the authority; the handler re-validates the body against the state
   * as it is now.
   *
   * @param id - the request
   * @param caller - the approver, as the gate named them
   * @param replay - `(request) => Promise<{ status, body }>`, the
   *   management API's run of the stored operation
   * @returns `{ ok, status, body, approval }`, or a refusal `{ ok: false,
   *   errors, errorCode, status }`
   */
  async approve(id: string, caller: Caller | null,
                replay: (row: Json) => Promise<Json>): Promise<Json> {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering DualControl.approve(). " + id);
    const found = self.undecidable(id, caller, 'approve');
    if (found.out) {
      log.debug("Leaving DualControl.approve(). Undecidable.");
      return found.out;
    }
    const refused = self.mayDecide(found.row, caller, 'approve');
    if (refused) {
      log.debug("Leaving DualControl.approve(). May not decide.");
      return Object.assign({ status: HttpStatus.FORBIDDEN }, refused);
    }
    const claimed = await self.claimDecision(found.row, caller, 'approve');
    if (claimed.out) {
      log.debug("Leaving DualControl.approve(). Not the first.");
      return claimed.out;
    }
    const pending = claimed.row;
    const tookAt = self.nowS();
    // THE REQUESTER STILL HOLDS IT: a role revoked since the request was
    // made takes the request with it, as it would have taken the act.
    if (!self.requesterStillHolds(pending)) {
      writeScope.compensate(function () {
        return self.giveBack(claimed.handle);
      });
      self.finish(pending, 'failed', caller.name,
                  'the requester no longer holds ' + pending.authority,
                  'STS-ADMIN-0979');
      log.debug("Leaving DualControl.approve(). Requester lost it.");
      return { ok: false, status: HttpStatus.CONFLICT, errorCode:
        'STS-ADMIN-0979',
               errors: [pending.requester.name + ' no longer holds ' +
                        pending.authority + ', so the act they asked for is ' +
                        'not run.'] };
    }
    // AND THE ACT IS STILL THE ONE ASKED FOR (#3279): what it would do has
    // not changed since, by another act or by a change nothing holds.
    if (!self.basisStands(pending)) {
      writeScope.compensate(function () {
        return self.giveBack(claimed.handle);
      });
      const changed = 'the administrator role, group or members it ' +
        'concerns changed after it was asked for';
      self.finish(pending, 'failed', caller.name, changed, 'STS-ADMIN-1140');
      log.debug("Leaving DualControl.approve(). Changed since.");
      return { ok: false, status: HttpStatus.CONFLICT,
               errorCode: 'STS-ADMIN-1140',
               errors: ['The act was not run: ' + changed + '. Ask for it ' +
                        'again.'] };
    }
    // COMMITTED BEFORE THE ACT STARTS, outside this operation: from here a
    // process that stops leaves a row saying the act may have run.
    const approved = Object.assign({}, pending, {
      status: 'approved', decidedBy: caller.name, decidedAt: tookAt,
      runner: self.deps.runner() });
    const why = await self.commitApart(approved);
    if (why || self.nowS() - tookAt > START_WITHIN_S) {
      log.error(errorCodes.tag('STS-ADMIN-0984') + 'dual control: the ' +
                'approval of ' + pending.id + ' could not be recorded (' +
                (why || 'it took too long') + '); the act was not run.');
      // Not run, so it is as it was: the row first, then the claim. The
      // claim goes back even when the row could not be put back, because
      // nothing ran: a later approval runs the act at most once. Kept, it
      // would answer every later decision 409 until the request expired.
      const undone = await self.commitApart(pending);
      await self.giveBack(claimed.handle);
      self.recordRefusedDecision(pending.id, caller, 'approve',
                                 'STS-ADMIN-0984');
      log.debug("Leaving DualControl.approve(). Not recorded.");
      if (!undone) {
        return self.notRecorded();
      }
      return { ok: false, status: HttpStatus.SERVICE_UNAVAILABLE,
               errorCode: 'STS-ADMIN-0984',
               errors: ['The approval could not be recorded, and could not ' +
                        'be taken back either. The act was not run. If the ' +
                        'request still shows as pending, it can be decided ' +
                        'again. If it shows as approved, it is ended within ' +
                        Math.round(ABANDONED_S / 60) + ' minutes as failed, ' +
                        'outcome not known: it was not run, so ask for it ' +
                        'again then.'] };
    }
    // The claim is KEPT from here, whatever becomes of this operation. If it
    // is rolled back, so is what the act wrote here, and the record says so.
    // An act past the time limit was NOT undone by this rollback, and may
    // still be running: the record says the outcome is not known.
    let stillRunning = false;
    writeScope.compensate(function () {
      if (stillRunning) {
        self.finish(approved, 'failed', caller.name,
                    'approved; the act was still running when the approval ' +
                    'could not be saved, so its outcome is not known and ' +
                    'it may still be running; check before asking again',
                    'STS-ADMIN-0985');
        return;
      }
      self.finish(approved, 'failed', caller.name,
                  'approved and run, and what it changed was undone because ' +
                  'the result could not be saved; ask for it again',
                  'STS-ADMIN-0986');
    });
    const row = Object.assign({}, approved);
    const answer = await self.runAct(row, replay);
    if (answer.timedOut) {
      stillRunning = true;
      // STILL RUNNING. The request stays approved with its claim, and is
      // ended with what the act answers when it does; a process that stops
      // first leaves it to the job (STS-ADMIN-0985).
      answer.finished.then(function (late: Json) {
        writeScope.independent(function () {
          self.recordOutcome(row, late, caller, ' after ' +
                             Math.round(HELD_ACT_ANSWER_MS / 1000) +
                             ' seconds');
        });
      }, function (e: any) {
        log.debug("Caught in DualControl.approve(): " +
                  ((e && e.message) || e));
      });
      log.warn(errorCodes.tag('STS-ADMIN-0987') + 'dual control: ' + row.id +
               ' (' + row.operationId + ') is still running after ' +
               Math.round(HELD_ACT_ANSWER_MS / 1000) + ' seconds.');
      log.debug("Leaving DualControl.approve(). Still running.");
      return { ok: false, status: HttpStatus.ACCEPTED,
               errorCode: 'STS-ADMIN-0987',
               errors: ['The act is still running, so its outcome is not ' +
                        'known yet. Nothing it did is undone. The request ' +
                        'stays approved and cannot be approved again; read ' +
                        'it later to see how it ended.'],
               approval: self.viewOf(approved) };
    }
    const outcome = self.recordOutcome(row, answer, caller, '');
    log.debug("Leaving DualControl.approve(). " + outcome.status);
    return { ok: outcome.ok, status: outcome.status, body: answer.body || {},
             queued: outcome.queued,
             recorded: outcome.code, approval: self.viewOf(outcome.ended) };
  }

  // What an approved act answered, recorded on the request and in the audit
  // log: done, refused when it ran (its own answer kept), or failed and
  // undone. The audit row is written once the approval commits; a rolled
  // back approval records its own failure (STS-ADMIN-0986) instead.
  private recordOutcome(row: Json, answer: Json, caller: Caller,
                        late: string): Json {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering DualControl.recordOutcome(). " + row.id);
    const status = Number(answer.status) || HttpStatus.INTERNAL_SERVER_ERROR;
    const failed = status >= HttpStatus.INTERNAL_SERVER_ERROR;
    const ok = status < HttpStatus.BAD_REQUEST &&
      !!(answer.body && answer.body.ok !== false);
    // Undone only when it failed inside the time limit AND units are on
    // (`persistence.atomicUnits`): with them off nothing is rolled back.
    const undone = failed && !late && writeScope.atomicUnits();
    const code = ok ? '' : (undone ? 'STS-ADMIN-0988' : 'STS-ADMIN-0980');
    // The replay's own code for an act it did not run, where it has one.
    const recorded = !failed && !ok && answer.errorCode || code;
    // AN ACT THAT ANSWERED BEFORE IT RAN (#1651): it is a run of the
    // scheduler's now, and the request says so and names it. What becomes of
    // it is the run's to record, whose row names this request in turn.
    const queued = ok && answer.body.accepted === true
      ? String(answer.body.runId || '') : '';
    let said = queued ? 'was queued as run ' + queued + late
      : ok ? 'ran' + late
      : (failed ? (undone ? 'failed when it ran, and what it changed was ' +
                            'undone'
                          : 'failed' + (late || ' when it ran') + '; what ' +
                            'it changed was not undone')
                : 'was refused when it ran' + late);
    row.outcome = { status: status, ok: ok,
                    errors: ok ? [] : [].concat((answer.body &&
                                                 answer.body.errors) || []) };
    if (queued) {
      row.outcome.run = queued;
    }
    // ONLY OVER A ROW STILL `approved`: one the job or a rolled-back
    // approval has ended keeps its record, and this outcome is the audit
    // log's alone.
    const now = self.deps.requests.get(row.id);
    const open = !now || now.status === 'approved';
    const ended = open
      ? self.finish(row, ok ? 'done' : 'failed', caller.name,
                    'approved, and the act ' + said, code)
      : now;
    if (!open) {
      said = said + ', after the request had been ended as ' + now.status;
    }
    const entry = { action: 'admin.dual-control.approved', category: 'admin',
                    actor: row.requester.name, target: row.id,
                    errorCode: recorded, outcome: ok ? 'success' : 'failure',
                    summary: row.what + ' (' + row.operationId + '), asked ' +
                             'by ' + row.requester.name + ', approved by ' +
                             caller.name + ', ' + said + '.',
                    detail: { request: row.id, operation: row.operationId,
                              requestedBy: row.requester.name,
                              approvedBy: caller.name,
                              approverRealm: String(caller.realm || ''),
                              status: status } };
    writeScope.afterCommit(function () {
      audit.audit(entry);
    });
    log.debug("Leaving DualControl.recordOutcome().");
    return { ok: ok, status: status, ended: ended, code: recorded,
             queued: queued };
  }

  /**
   * Refuses a held act. The same people may refuse as may approve.
   *
   * @param id - the request
   * @param caller - who refuses, as the gate named them
   * @param reason - why, optional
   * @returns `{ ok: true, approval }` or a refusal
   */
  async refuse(id: string, caller: Caller | null,
               reason?: string): Promise<Json> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DualControl.refuse(). " + id);
    const found = this.undecidable(id, caller, 'refuse');
    if (found.out) {
      log.debug("Leaving DualControl.refuse(). Undecidable.");
      return found.out;
    }
    const refused = this.mayDecide(found.row, caller, 'refuse');
    if (refused) {
      log.debug("Leaving DualControl.refuse(). May not decide.");
      return Object.assign({ status: HttpStatus.FORBIDDEN }, refused);
    }
    const claimed = await self.claimDecision(found.row, caller, 'refuse');
    if (claimed.out) {
      log.debug("Leaving DualControl.refuse(). Not the first.");
      return claimed.out;
    }
    writeScope.compensate(function () {
      return self.giveBack(claimed.handle);
    });
    const ended = self.finish(claimed.row, 'refused', caller.name,
                              String(reason || '').slice(0, 500) || 'refused');
    log.debug("Leaving DualControl.refuse().");
    return { ok: true, approval: self.viewOf(ended) };
  }

  /**
   * Withdraws a held act. Only its requester may.
   *
   * @param id - the request
   * @param caller - who withdraws, as the gate named them
   * @param reason - why, optional
   * @returns `{ ok: true, approval }` or a refusal
   */
  async withdraw(id: string, caller: Caller | null,
                 reason?: string): Promise<Json> {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering DualControl.withdraw(). " + id);
    const found = this.undecidable(id, caller, 'withdraw');
    if (found.out) {
      log.debug("Leaving DualControl.withdraw(). Undecidable.");
      return found.out;
    }
    const row = found.row;
    const name = String((caller && caller.name) || '');
    // A namesake in the other realm that may decide it is not who asked.
    const from = String((caller && caller.realm) || '');
    if (!name || name.toLowerCase() !==
        String(row.requester.name).toLowerCase() ||
        (from && row.requester.realm && from !== row.requester.realm)) {
      audit.audit({ action: 'admin.dual-control.decision-refused',
                    category: 'admin', actor: name, target: row.id,
                    errorCode: 'STS-ADMIN-0981',
                    detail: { request: row.id, verb: 'withdraw' } });
      log.debug("Leaving DualControl.withdraw(). Not the requester.");
      return { ok: false, status: HttpStatus.FORBIDDEN, errorCode:
        'STS-ADMIN-0981',
               errors: ['Only ' + row.requester.name + ', who asked for ' +
                        'this act, may withdraw it. Refuse it instead.'] };
    }
    const claimed = await self.claimDecision(row, caller, 'withdraw');
    if (claimed.out) {
      log.debug("Leaving DualControl.withdraw(). Not the first.");
      return claimed.out;
    }
    writeScope.compensate(function () {
      return self.giveBack(claimed.handle);
    });
    const ended = self.finish(claimed.row, 'withdrawn', name,
                              String(reason || '').slice(0, 500) ||
                                'withdrawn');
    log.debug("Leaving DualControl.withdraw().");
    return { ok: true, approval: self.viewOf(ended) };
  }

  // Whether the requester holds the act's authority now: the roles their
  // token's subject would be decided on, asked afresh (held ∩ carried, with
  // the authority's own permission carried).
  private requesterStillHolds(row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering DualControl.requesterStillHolds().");
    let held = false;
    try {
      const scope = row.authority === 'SECURITY_ADMIN' ? 'admin:security'
                                                       : 'admin:write';
      const claims: Json = { sub: row.requester.sub || row.requester.name,
                             client_id: row.requester.clientId || undefined };
      const effective = this.deps.loadRolePermissions().effectiveRoles(
        claims, [scope], row.requester.realm || this.deps.realms.currentId());
      held = (effective.roles || []).indexOf(row.authority) >= 0;
    } catch (e) {
      // Not known is not held: the act is not run on a guess.
      log.debug("Caught in DualControl.requesterStillHolds(): " +
                ((e && e.message) || e));
      held = false;
    }
    log.debug("Leaving DualControl.requesterStillHolds(). " + held);
    return held;
  }

  // Moves a request to a finished status, with its audit row: the caller
  // holds its claim. `approved` rows write their own row in approve(); every
  // other status's is here. A NEW ROW rather than an edit of the held one,
  // so a decision that is rolled back leaves the one before it as it was.
  private finish(from: Json, status: string, actor: string, reason: string,
                 code?: string): Json {
    const { log, audit, requests } = this.deps;
    log.debug("Entering DualControl.finish(). " + from.id + " " + status);
    const now = this.nowS();
    const row = Object.assign({}, from, {
      status: status, decidedAt: from.decidedAt || now, reason: reason,
      keepUntil: now + RETENTION_S });
    if (actor) {
      row.decidedBy = actor;
    }
    requests.set(row.id, row);
    if (status !== 'done' && status !== 'failed') {
      audit.audit({ action: status === 'refused'
                      ? 'admin.dual-control.refused'
                      : (status === 'withdrawn'
                        ? 'admin.dual-control.withdrawn'
                        : 'admin.dual-control.expired'),
                    category: 'admin',
                    actor: actor || 'the two-person approval service',
                    target: row.id, errorCode: code || '',
                    summary: row.what + ' (' + row.operationId + '), asked ' +
                             'by ' + row.requester.name + ', ' + status +
                             (reason ? ': ' + reason : '') + '.',
                    detail: { request: row.id, operation: row.operationId,
                              requestedBy: row.requester.name,
                              decidedBy: actor || '' } });
    } else if (status === 'failed' && code !== 'STS-ADMIN-0980' &&
               code !== 'STS-ADMIN-0988') {
      const notRun = code === 'STS-ADMIN-0979';
      audit.audit({ action: 'admin.dual-control.failed', category: 'admin',
                    actor: actor, target: row.id, errorCode: code,
                    outcome: notRun ? 'refused' : 'failure',
                    summary: row.what + ' (' + row.operationId + ') ' +
                             (notRun ? 'was not run: ' : 'did not complete: ') +
                             reason + '.',
                    detail: { request: row.id, operation: row.operationId,
                              requestedBy: row.requester.name,
                              decidedBy: actor } });
    }
    log.debug("Leaving DualControl.finish().");
    return row;
  }

  // -------------------------------------------------------------------------
  // WHAT IS PENDING, READ FROM THE ROWS. It was an index row of its own
  // until #1590: one row every hold and every decision wrote whole, so an act
  // held at one node while another was held or decided elsewhere left the
  // list, or came back to it.
  // -------------------------------------------------------------------------
  // Whether a pending request is past its deadline. A hot path (every row of
  // a list): no Entering/Leaving pair.
  private due(row: Json): boolean {
    return row.status === 'pending' && Number(row.expiresAt) <= this.nowS();
  }

  // Every stored request.
  private rows(): Json[] {
    const { log, requests } = this.deps;
    log.debug("Entering DualControl.rows().");
    const out: Json[] = [];
    requests.forEach(function (row: Json, key: string) {
      if (key.indexOf(ID_PREFIX) === 0 && row) {
        out.push(row);
      }
    });
    log.debug("Leaving DualControl.rows(). " + out.length);
    return out;
  }

  // How many requests wait for a decision.
  private pendingCount(): number {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DualControl.pendingCount().");
    const out = self.rows().filter(function (row: Json) {
      return row.status === 'pending' && !self.due(row);
    }).length;
    log.debug("Leaving DualControl.pendingCount(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE JOB (rcbj's rule on periodic work): expiry, the decisions a stopped
  // process left, and the retention.
  // -------------------------------------------------------------------------
  /**
   * One run in the ambient realm: every pending request past its deadline
   * moved to `expired` under its claim, every approval whose process stopped
   * ended as `failed`, and every finished one past its retention removed.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ summary }`
   */
  async sweep(ctx?: Json): Promise<Json> {
    const { log, requests, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering DualControl.sweep().");
    const now = self.nowS();
    let expired = 0;
    let removed = 0;
    let stopped = 0;
    try {
      const rows = self.rows();
      for (let i = 0; i < rows.length; i += 1) {
        if (ctx && typeof ctx.stillOwner === 'function' && !ctx.stillOwner()) {
          break;
        }
        const row = rows[i];
        if (self.due(row)) {
          expired += await self.expire(row) ? 1 : 0;
        } else if (row.status === 'approved' &&
                   Number(row.decidedAt) + ABANDONED_S <= now) {
          // LEFT while the node running it is alive, up to RUNNING_MAX_S: a
          // slow act is still running, and a record saying it stopped would
          // invite running it twice.
          // A thread its front reaped has stopped whatever its start says
          // (#2825).
          const alive = self.threadGone(row.runner) ? false
            : self.deps.runnerAlive(row.runner);
          const overdue = Number(row.decidedAt) + RUNNING_MAX_S <= now;
          if (alive === true && !overdue) {
            continue;
          }
          self.finish(row, 'failed', row.decidedBy, alive === false
            ? 'the service stopped while it was being run, so it is not ' +
              'known whether it was done; check before asking again'
            : 'its outcome is not known and it may still be running; check ' +
              'before asking again', 'STS-ADMIN-0985');
          stopped += 1;
        } else if (row.status !== 'pending' && row.status !== 'approved' &&
                   Number(row.keepUntil) <= now) {
          requests.delete(row.id);
          removed += 1;
        }
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-ADMIN-0982') + 'dual control: the ' +
                'sweep failed: ' + ((e && e.message) || e));
      throw e;
    }
    const summary = expired || removed || stopped
      ? expired + ' held act(s) expired, ' + removed + ' removed' +
        (stopped ? ', ' + stopped + ' ended with the outcome unknown' : '') +
        '.' : '';
    log.debug("Leaving DualControl.sweep(). " + (summary || 'Nothing.'));
    return { summary: summary };
  }

  /**
   * Records that a request worker thread has gone (#2825): the front
   * process's pool calls it when it reaps one, so an act the thread was
   * running is ended as stopped by the next sweep past the abandon delay
   * rather than at RUNNING_MAX_S.
   *
   * @param run - the thread's run id (`cluster.js`'s `threadRun()`)
   */
  noteThreadGone(run: string): void {
    const { log, realms, goneThreads } = this.deps;
    const self = this;
    log.debug("Entering DualControl.noteThreadGone().");
    if (!run) {
      log.debug("Leaving DualControl.noteThreadGone(). No run.");
      return;
    }
    realms.run(realms.get(realms.DEFAULT_ID), function () {
      goneThreads.set(String(run), { at: self.nowS() });
    });
    log.debug("Leaving DualControl.noteThreadGone().");
  }

  // Whether the thread a runner names is one a front reported gone.
  private threadGone(runner: Json): boolean {
    const { log, realms, goneThreads } = this.deps;
    log.debug("Entering DualControl.threadGone().");
    const run = runner && runner.thread ? String(runner.thread) : '';
    const out = !!run && !!realms.run(realms.get(realms.DEFAULT_ID),
      function () {
        return goneThreads.get(run);
      });
    log.debug("Leaving DualControl.threadGone(). " + out);
    return out;
  }

  // Ends one request at its deadline, under its claim: one somebody is
  // deciding is left to them. One whose claim is held and which is still
  // pending ABANDONED_S after the deadline was left by a process that stopped
  // before it recorded an approval, so nothing ran, and it expires too.
  private async expire(row: Json): Promise<boolean> {
    const { log, requests } = this.deps;
    const self = this;
    log.debug("Entering DualControl.expire(). " + row.id);
    const won = await self.take(row, 'expire');
    const held = requests.get(row.id);
    const abandoned = !won.ok && won.reason === 'used' &&
      Number(row.expiresAt) + ABANDONED_S <= self.nowS();
    if (!held || !self.due(held) || !(won.ok || abandoned)) {
      if (won.ok) {
        await self.giveBack(won.handle);
      }
      log.debug("Leaving DualControl.expire(). Left.");
      return false;
    }
    if (won.ok) {
      writeScope.compensate(function () {
        return self.giveBack(won.handle);
      });
    }
    self.finish(held, 'expired', '', 'it reached its deadline');
    log.debug("Leaving DualControl.expire().");
    return true;
  }

  /**
   * Registers the job with the scheduler, once per process.
   *
   * @returns true when registered, false when it already was
   */
  registerJobs(): boolean {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering DualControl.registerJobs().");
    const s = self.deps.loadScheduler();
    if (s.job(JOB)) {
      log.debug("Leaving DualControl.registerJobs(). Already there.");
      return false;
    }
    s.register({
      id: JOB,
      title: 'Two-person approval expiry',
      describe: 'Moves every administrator act held for a second ' +
                'administrator (#2166) past its deadline to expired, ' +
                'writing its audit row, ends as failed one whose node ' +
                'stopped while it ran, and removes a finished one a week ' +
                'after it finished. A read applies the deadline itself, ' +
                'so an expired act is never run between two runs.',
      owner: 'admin-core/dual_control.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return JOB_EVERY_MS;
      },
      off: function (): string {
        let open = 0;
        try {
          open = self.rows().filter(function (row: Json) {
            return row.status === 'pending' || row.status === 'approved';
          }).length;
        } catch (e) {
          log.debug("Caught in off(): " + ((e && e.message) || e));
        }
        return config.value(SETTING) !== true && !open
          ? 'admin.dualControl is off in this realm and nothing is held.'
          : '';
      },
      manual: true,
      timeoutS: 120,
      run: function (ctx: Json): Promise<Json> {
        return Promise.resolve().then(function () {
          return self.sweep(ctx);
        });
      }
    });
    log.debug("Leaving DualControl.registerJobs().");
    return true;
  }

  /**
   * Forgets every request of the ambient realm. For a test.
   */
  resetForTests(): void {
    const { log, requests } = this.deps;
    log.debug("Entering DualControl.resetForTests().");
    const keys: string[] = [];
    requests.forEach(function (value: Json, key: string) {
      keys.push(key);
    });
    keys.forEach(function (key: string) {
      requests.delete(key);
    });
    log.debug("Leaving DualControl.resetForTests().");
  }

  // The clock, in seconds. A hot path (every read asks it): no
  // Entering/Leaving pair.
  private nowS(): number {
    return Math.floor(this.deps.now() / 1000);
  }

  /**
   * Formats epoch seconds as an RFC 3339 instant.
   *
   * @param s - epoch seconds
   * @returns the instant, `Z`
   */
  static instant(s: number): string {
    log.debug("Entering DualControl.instant().");
    const n = Number(s);
    log.debug("Leaving DualControl.instant().");
    return Number.isFinite(n) && n > 0 && n < 8.64e12
      ? new Date(n * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z') : '';
  }
}

// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2); the job is
// registered when it is installed, as `authzen_access_request.ts`'s is.
const slot = new InstanceSlot<DualControl>(
  'admin-core/dual_control',
  () => new DualControl(DualControl.defaultDeps()),
  function (instance: DualControl): void {
    instance.registerJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Two-person approval for high-risk administrator acts (#2166).
 * @namespace
 */
export = {
  DualControl: DualControl,
  installInstance: (instance: DualControl): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  HELD: HELD,
  REFUSED: REFUSED,
  STATES: STATES,
  JOB: JOB,
  SETTING: SETTING,
  LIFETIME_SETTING: LIFETIME_SETTING,
  on: slot.forward('on'),
  lifetimeS: slot.forward('lifetimeS'),
  rowOf: slot.forward('rowOf'),
  table: slot.forward('table'),
  heldRowFor: slot.forward('heldRowFor'),
  bodyToHold: slot.forward('bodyToHold'),
  splitProblem: slot.forward('splitProblem'),
  actOfRun: slot.forward('actOfRun'),
  holderOf: slot.forward('holderOf'),
  reachesPast: slot.forward('reachesPast'),
  alsoDecides: slot.forward('alsoDecides'),
  homeOf: slot.forward('homeOf'),
  holders: slot.forward('holders'),
  approversOf: slot.forward('approversOf'),
  asksSecondAdministrator: slot.forward('asksSecondAdministrator'),
  runsOnOneWord: slot.forward('runsOnOneWord'),
  hold: slot.forward('hold'),
  get: slot.forward('get'),
  list: slot.forward('list'),
  viewOf: slot.forward('viewOf'),
  state: slot.forward('state'),
  approve: slot.forward('approve'),
  refuse: slot.forward('refuse'),
  withdraw: slot.forward('withdraw'),
  sweep: slot.forward('sweep'),
  noteThreadGone: slot.forward('noteThreadGone'),
  registerJobs: slot.forward('registerJobs'),
  resetForTests: slot.forward('resetForTests')
};
