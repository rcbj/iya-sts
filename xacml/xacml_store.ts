// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_store.ts
//
// ---------------------------------------------------------------------------
// THE POLICY STORE, AND `ou=policies` IS IT.
//
// There is no store here. A policy is an entry in the embedded directory under
// `ou=policies`, exactly the way `ou=federations` IS the federation register
// and the SPIFFE registry is its two containers — and for the same three
// reasons, none of which is tidiness:
//
//   1. PERSISTENCE COMES FOR FREE, IN ALL THREE MODES. `persistence/` writes
//      the directory, so a policy survives a restart under `postgres` and
//      under `ldif` with nothing added to any driver. A store of this module's
//      own would have needed a fourth thing to persist, three driver changes,
//      and a migration.
//   2. PER-REALM ISOLATION COMES FOR FREE. The directory is `realms.map()`, so
//      `/realm/acme/...` gets its own `ou=policies` and cannot see the default
//      realm's. A `new Map()` here would have been process-wide, and
//      `tests/realm_isolation.js` exists because that mistake has been made in
//      this repository twice already.
//   3. IT IS INSPECTABLE WITH `ldapsearch`, and it appears on
//      `/admin/ldap/directory` beside everything else, rather than being a
//      private table only this module can show anybody.
//
// This module owns the SCHEMA — what a policy entry carries — and the
// directory functions arrive through `setDirectory()`, filled by
// `ldap/ldap_server.js` at require time. That is the same inverted install
// `federation.js` and `spiffe_registry.js` take, and for the same reason: this
// module must not require `ldap_server.js`, because doing so would drag every
// `/ldap` route into the router at whatever point this file is first loaded.
//
// ---------------------------------------------------------------------------
// A POLICY IS STORED AS ITS XML, AND THE PARSE IS CACHED BESIDE IT.
//
// The entry holds the DOCUMENT — `xacmlPolicyDocument`, the XACML 3.0 XML as
// written — and not a decomposition of it into attributes. Two reasons, and
// the second is the one that matters:
//
//   * a policy is a document somebody authored, and round-tripping it through
//     a set of LDAP attributes would lose comments, ordering and whitespace
//     that a policy author put there on purpose;
//   * an `ldapmodify` of the document is then a policy change, with no way for
//     the stored XML and a parsed copy to disagree — because there is no
//     stored parsed copy. The cache below is keyed by the document's own
//     digest, so editing the entry through ANY door invalidates it.
//
// The indexed attributes beside it (`xacmlPolicyId`, `xacmlVersion`,
// `xacmlEnabled`, `xacmlCombiningAlgId`) are DERIVED from the document at
// write time. They exist so that the console can list policies without parsing
// every one, and they are never read back as the truth about a policy — if one
// disagrees with the document, the document wins and the attribute is stale.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `XacmlStore` takes the logger, the error-code registry, the engine's
// XML reader and the hash it keys the parse cache by through its constructor.
// Both slots — `setDirectory()`, filled by `ldap/ldap_server.js`, and
// `setChangeObserver()`, filled by `xacml.ts` — are methods of it and are
// still exported under their old names, as is every other old name.
//
// R2 (#50): `common/protocol_stack.ts` builds the instance and installs it;
// the old exports are facades for the JavaScript callers, and a process
// without the root builds the default when this module loads. The two
// installed references and the parse cache stay module-level, declared as
// they were.
//
// **`setDirectory()` IS STATIC AND `seed()` IS HELD, BECAUSE
// `ldap/ldap_server.js` CALLS BOTH WHILE IT LOADS** — inside the root's
// require of `admin-ui/crypto_metadata`, before the root reaches this
// module's build line. A facade there would build the default instance
// early, and the root's install would then be refused. Filling a
// module-level reference needs no instance, so `setDirectory()` does not
// ask for one; `seed()` does, so a call made before any instance exists is
// recorded and run by `wire()` when the root installs this module — still
// before anything listens, and against the directory already installed.
// ---------------------------------------------------------------------------

// The one place this service hashes (#453).
import ModelTables = require('../common/model_tables');
import DomainClasses = require('../common/domain_classes');
import crypto = require('../common/crypto');
import helpers = require('../common/helpers');
import ownMembers = require('../common/own_members');
// The error-code registry (a leaf). A refused write's code is marked on the
// RESULT as a non-enumerable property, so the console and `/admin-api` can mark
// their response with it and no serialisation of the result carries it out.
// This module is not one the remote PEP container copies, so the require costs
// that image nothing.
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
import InstanceSlot = require('../common/instance_slot');
// The ambient realm a revision is reconciled in (#2352); loaded long before
// this module, so the require moves nothing.
import realms = require('../common/realms');
import ProtectedFields = require('../common/protected_fields');
// The engine's vocabulary. Nothing here reads it, but the original required it
// at this point, and an `import` whose name is unused is dropped by the
// compiler — so it stays a bare require, which is kept, to leave the load
// order exactly as it was.
require('./xacml_model');
import xml = require('./xacml_xml');
// The save's bound on a regexp-match pattern (#2220); `xacml_xml.js` has
// already loaded it, so the require moves nothing.
import validate = require('./xacml_validate');
import StandingPolicy = require('./standing_policy');

// The directory functions this module calls, installed by
// `ldap/ldap_server.js`.
interface PolicyDirectory {
  allPolicies(): Array<{ name: string; dn: string;
                         attributes: Record<string, any> }>;
  writePolicy(name: string, attributes: Record<string, any>): any;
  deletePolicy(name: string): any;
  // #2352: the revision stamps. Optional, so a test's double that predates
  // them is a repository with no revisions rather than a broken one.
  stampPolicy?(name: string, attributes: Record<string, any>): boolean;
  policyRepository?(): { attributes: Record<string, any> } | null;
  stampPolicyRepository?(attributes: Record<string, any>): boolean;
  // The directory's clock for ou=policies, which every write under it
  // moves: what the revision state is cached on.
  policyGeneration?(): number | string;
  [name: string]: any;
}

// One policy entry, as `all()` answers it.
interface PolicyRow {
  name: string;
  dn: string;
  id: string | null;
  kind: string;
  version: string;
  combiningAlgId: string;
  description: string;
  enabled: boolean;
  isRoot: boolean;
  document: string;
  // The owning application's identifier (#564), or null for an ordinary
  // policy; and when that application was deleted, or null.
  application: string | null;
  orphanedAt: string | null;
  // The reverse-proxy route the policy was generated for (#1760), as
  // `<pep>/<route>`, or null for a policy somebody wrote.
  pepRoute: string | null;
  // The dynamic role whose eligibility policy this is (#1072), or null.
  role: string | null;
  // The repository revision at which this entry last changed (#2352), or
  // null while none has been assigned (a write the reconcile has not seen
  // yet, or an entry from before revisions); and the digest of what it was
  // assigned for, '' with none.
  revision: number | null;
  revisionDigest: string;
}

// What the repository's revisions are, as the directory records them now
// (#2352): `revision()`'s answer and whether a reconcile has work to do.
interface RevisionState {
  revision: number;
  digest: string;
  fingerprint: string;
  pending: boolean;
  // The cache key it was computed at; '' where it is not cached.
  key: string;
  // The container records a revision below the counter's high-water mark:
  // a restore or an edit took it back, and every entry is re-stamped.
  rollback: boolean;
  // Entries carrying a revision above the mark, written by hand.
  forged: string[];
}

// What `write()` is told besides the document.
interface WriteOptions {
  isRoot?: boolean;
  enabled?: boolean;
  description?: unknown;
  // #564. Absent means "keep what the entry already says": see write().
  application?: string | null;
  orphanedAt?: string | null;
  // #1760. Absent means "keep what the entry already says", as above.
  pepRoute?: string | null;
  // #1072. Absent means "keep what the entry already says", as above.
  role?: string | null;
  // #3028. A security administrator asks, so an entry that decides standing
  // approvals may change. Without it no door changes one.
  security?: boolean;
}

// What `write()` answers.
interface WriteResult {
  ok: boolean;
  why?: string;
  problems?: any;
  id?: string;
  kind?: string;
}

interface XacmlStoreDeps {
  log: { debug(message: string): void; warn(message: string): void };
  errorCodes: {
    tag(code: string): string;
    codeOf(target: any): string;
    mark<T>(target: T, code: string): T;
  };
  xml: { parsePolicy(document: string): any };
  patternProblemsIn(policy: any): string[];
  sha256Hex(text: string): string;
}

// ---------------------------------------------------------------------------
// THE SCHEMA. Published on `/admin/ldap/*` the way every other container's is,
// because this directory is schemaless and a container of entries carrying
// invented attributes needs to say what they mean somewhere.
// ---------------------------------------------------------------------------
// The table is written in models/directory/xacml_policy.tsp (#1390).
const SCHEMA = ModelTables.schema('xacmlPolicy');

// The directory functions, installed by `ldap/ldap_server.js`.
let directory: PolicyDirectory | null = null;
let warnedAboutNoDirectory = false;

// ---------------------------------------------------------------------------
// THE CHANGE OBSERVER, FILLED BY `xacml.ts`, AND IT IS AN INVERTED HOOK FOR A
// REASON THAT IS PURELY MECHANICAL.
//
// A repository change is what nudges a registered remote PEP (phase five), and
// the nudge lives in `xacml_pep_http.ts` behind the register in
// `xacml_pep_registry.ts` — which requires THIS module, for the sync token it
// computes over the repository's content. So a require in the obvious
// direction closes a cycle, and node answers a cycle with a half-initialised
// module rather than with an error.
//
// **IT IS ALSO NOT THE MECHANISM, AND THAT IS WHY THERE IS EXACTLY ONE OF
// THEM.** Every door that writes a policy through this module moves it — the
// console, the editor, a template, an ALFA import, `/admin-api` — and one door
// does NOT: an `ldapmodify` on 389 changes `xacmlPolicyDocument` without ever
// entering this file. That is a gap in the NUDGE and not in the design, for
// the reason `xacml_pep_http.ts` argues at length: a PEP pulls on its own
// interval and converges regardless, so the worst an unhooked door can cost is
// one polling interval. A second hook down in the directory to close it would
// be buying nothing with a dependency.
// ---------------------------------------------------------------------------
let changeObserver: ((what: string) => void) | null = null;

// Parsed policies, keyed by the SHA-256 of the document text. Keyed by content
// rather than by policy id or DN precisely so that a change made through any
// door — the console, `/admin-api`, an `ldapmodify` on 389, an LDIF restore —
// invalidates it without anything having to remember to.
const parsed = new Map();

// BOUNDED SINCE 2026-09-18, least recently used first. It was unbounded, and
// said so: the entries were every policy document ever read in this process,
// and an edited document left its old parse behind for good. A hit now moves
// the entry to the back, so what goes at the bound is a parse nothing has
// asked for longest — most often an edited policy's old text — and a parse
// that is asked for again is simply done again.
import XacmlProperties = require('./properties');
const MAX_PARSED_POLICIES = XacmlProperties.MAX_PARSED_POLICIES;

// Described to `/admin/caches` (#74, rule 3ap).
const parsedCount = cacheRegistry.register({
  name: 'xacml.parsed-policies',
  title: 'Parsed XACML policies',
  description: 'Policies and policy sets from ou=policies, parsed and ' +
    'statically validated once per document text, keyed by the SHA-256 of ' +
    'that text so a change through any door is a new entry.',
  owner: 'xacml/xacml_store.ts',
  scope: 'process',
  maxEntries: function (): number {
    return MAX_PARSED_POLICIES;
  },
  bound: 'Enforced: ' + MAX_PARSED_POLICIES + ' parses, the least recently ' +
    'used dropped; a dropped policy is parsed again when next asked for.',
  lifetime: function (): string {
    return 'No expiry: keyed by content, so an edited policy is a new ' +
      'entry and its old parse goes when it is the least recently used.';
  },
  entries: function (): unknown[] {
    const out: unknown[] = [];
    parsed.forEach(function (policy: any, digest: string): void {
      out.push({
        key: String((policy && policy.id) || '(no id)') + ' — sha256 ' +
          digest.slice(0, 16) + '…',
        validUntil: null,
        basis: 'content-keyed'
      });
    });
    return out;
  }
});

// ---------------------------------------------------------------------------
// THE SEEDED POLICY.
//
// This service seeds a directory — people, groups, containers — so that it
// answers something the moment it starts, and the policy repository follows
// the same rule for the same reason: a PDP with an empty repository answers
// NotApplicable to everything, which is indistinguishable from a PDP that is
// broken. One policy, seeded, makes `POST /xacml/pdp` about alice — and a
// remote PEP's `GET /protected?subject=alice` — mean something before
// anybody has authored anything.
//
// IT IS A REAL POLICY AND NOT A PLACEHOLDER. Role-based, in the shape the
// OASIS RBAC profile takes: a permission is granted to a role, and the role
// is an attribute of the subject — read here by the PIP off the person's own
// `employeeType` in the embedded directory, which is an attribute this
// service's seeded entries already carry. So the seeded policy and the seeded
// directory agree, and the first decision anybody asks for exercises the
// PDP, the repository AND the PIP rather than just the first of the three.
//
// `deny-unless-permit` deliberately: the combining algorithm that cannot
// return NotApplicable or Indeterminate, so the seeded repository never hands
// the embedded PEP an answer whose meaning depends on the PEP's bias. A
// reader who wants to see the bias matter should disable this policy or write
// one that can be Indeterminate — which is the point of the setting.
// ---------------------------------------------------------------------------
const SEED_NAME = 'seeded-rbac';

const SEED_DOCUMENT = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"',
  '        PolicyId="urn:sts:xacml:policy:seeded-rbac"',
  '        Version="1.0"',
  '        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:' +
    'rule-combining-algorithm:deny-unless-permit">',
  '  <Description>',
  '    Seeded by Iya-STS so that the PDP answers something before',
  '    anybody has authored a policy. Anyone whose directory entry carries',
  '    employeeType=staff may GET; anyone with employeeType=admin may do',
  '    anything. Everybody else is denied, because deny-unless-permit cannot',
  '    return NotApplicable. Replace it rather than editing it.',
  '  </Description>',
  '  <Target/>',
  '  <Rule RuleId="urn:sts:xacml:rule:admin-anything" Effect="Permit">',
  '    <Description>An admin may do anything.</Description>',
  '    <Target>',
  '      <AnyOf><AllOf>',
  '        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:' +
    'string-equal">',
  '          <AttributeValue',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"' +
    '>admin</AttributeValue>',
  '          <AttributeDesignator',
  '            Category="urn:oasis:names:tc:xacml:1.0:subject-category:' +
    'access-subject"',
  '            AttributeId="employeeType"',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"',
  '            MustBePresent="false"/>',
  '        </Match>',
  '      </AllOf></AnyOf>',
  '    </Target>',
  '  </Rule>',
  '  <Rule RuleId="urn:sts:xacml:rule:staff-read" Effect="Permit">',
  '    <Description>Staff may GET.</Description>',
  '    <Target>',
  '      <AnyOf><AllOf>',
  '        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:' +
    'string-equal">',
  '          <AttributeValue',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"' +
    '>staff</AttributeValue>',
  '          <AttributeDesignator',
  '            Category="urn:oasis:names:tc:xacml:1.0:subject-category:' +
    'access-subject"',
  '            AttributeId="employeeType"',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"',
  '            MustBePresent="false"/>',
  '        </Match>',
  '      </AllOf></AnyOf>',
  '      <AnyOf><AllOf>',
  '        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:' +
    'string-equal">',
  '          <AttributeValue',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"' +
    '>GET</AttributeValue>',
  '          <AttributeDesignator',
  '            Category="urn:oasis:names:tc:xacml:3.0:attribute-category:' +
    'action"',
  '            AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '            DataType="http://www.w3.org/2001/XMLSchema#string"',
  '            MustBePresent="false"/>',
  '        </Match>',
  '      </AllOf></AnyOf>',
  '    </Target>',
  '  </Rule>',
  '</Policy>'
].join('\n');

/**
 * The XACML policy repository, kept as entries under the realm's
 * `ou=policies` through the directory slot; there is no store of its own.
 *
 * Every document is parsed and statically validated before it is written.
 */
class XacmlStore {
  /**
   * The `ou=policies` schema, the object class and attributes a policy entry
   * carries, published on `/admin/ldap/*`.
   */
  static readonly SCHEMA = SCHEMA;

  /**
   * The `/admin-api` route whose answer carries this module's prose (#543
   * phase 2b): `/admin/ldap/policies`, which publishes SCHEMA. No other
   * answer carries it.
   */
  static readonly PROSE_ROUTES: readonly string[] =
    Object.freeze(['/admin-api/ldap/policies']);

  /**
   * Extracts this module's console prose (#543 phase 2b): the object
   * class's and each attribute's `what` in SCHEMA.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering XacmlStore.prose().");
    // Lazily, which is safe wherever this module sits in the require order;
    // the extractor is the only caller.
    const serverProse: typeof import('../common/server_prose') =
      require('../common/server_prose');
    const out = serverProse.harvest('xacmlPolicies.schema', SCHEMA, ['what']);
    helpers.log.debug("Leaving XacmlStore.prose(). " + Object.keys(out).length);
    return out;
  }
  /**
   * The entry name of the seeded policy, `seeded-rbac`.
   */
  static readonly SEED_NAME = SEED_NAME;
  /**
   * The seeded role-based policy document, `deny-unless-permit` over the
   * subject's `employeeType`.
   */
  static readonly SEED_DOCUMENT = SEED_DOCUMENT;

  /**
   * Builds the store over the given dependencies.
   * @param deps - the logger, error codes, the XML reader and a SHA-256
   * function keying the parse cache
   */
  constructor(private readonly deps: XacmlStoreDeps) {
    deps.log.debug("Entering XacmlStore.constructor().");
    deps.log.debug("Leaving XacmlStore.constructor().");
  }

  // -------------------------------------------------------------------------
  // AN OWNED POLICY (#564, #1072): one an application owns as its
  // fine-grained policy (`xacmlApplication`), or a dynamic role owns as its
  // eligibility policy (`xacmlRole`). Either is decided ALONE by the module
  // that owns it, so it is never the root, never in the PolicyIdReference
  // map and never sent to a remote PEP. One test, so the next kind of owner
  // is added in one place rather than at every filter.
  // -------------------------------------------------------------------------
  /**
   * Whether a policy row is owned by an application or a role.
   * @param row - the row, as `all()` answers it
   * @returns true for an owned policy
   */
  static owned(row: { application?: string | null;
                      role?: string | null } | null): boolean {
    return !!row && (!!row.application || !!row.role);
  }

  // The deps the composition root builds this class from: the real modules,
  // and the SHA-256 this module has always keyed its parse cache by.
  /**
   * Returns the dependencies built from the real modules, for the default
   * instance.
   * @returns the store's dependencies
   */
  static defaultDeps(): XacmlStoreDeps {
    helpers.log.debug("Entering XacmlStore.defaultDeps().");
    const deps: XacmlStoreDeps = {
      log: helpers.log,
      errorCodes: errorCodes,
      xml: xml,
      patternProblemsIn: validate.patternProblemsIn,
      sha256Hex: function (text: string): string {
        return crypto.digest('sha256', text, 'hex');
      }
    };
    helpers.log.debug("Leaving XacmlStore.defaultDeps().");
    return deps;
  }

  /**
   * Installs the function called after every successful write or removal,
   * which nudges the remote PEPs; a failure in it is logged, never thrown.
   * @param fn - the observer, given a sentence saying what changed; anything
   * not a function clears it
   */
  setChangeObserver(fn: unknown): void {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.setChangeObserver().');
    changeObserver = typeof fn === 'function'
      ? fn as (what: string) => void : null;
    log.debug('Leaving XacmlStore.setChangeObserver(). ' +
              (changeObserver ? 'Installed.' : 'Cleared.'));
  }

  // Called AFTER a successful write or removal, never before and never on a
  // refusal — a nudge sent for a policy the store then rejected would have
  // every PEP re-pull an unchanged repository, which is the one way an
  // optimisation can cost more than it saves. It must not throw into its
  // caller: a PEP that cannot be nudged is not a reason for a policy save to
  // fail.
  private changed(what: string): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.changed(). what=' + what);
    // The revision first (#2352), whether anybody watches or not: the
    // reconcile is started here and runs after this turn, so a door that
    // writes twice in one turn (set-root's demotion and promotion) is ONE
    // revision. NOT FOR THE SEED: a realm being built is numbered by the
    // first answer that reports a revision, as an entry from before
    // revisions is — a stamp started here lands in the middle of whatever
    // the process does next, a directory write and its store queries that
    // nothing asked for (`tests/sustained_load_costs.js` A6 counts them).
    if (!seeding) {
      this.reconcileSoon();
    }
    if (!changeObserver) {
      log.debug('Leaving XacmlStore.changed(). Nobody is watching.');
      return;
    }
    try {
      changeObserver(what);
    } catch (error) {
      log.debug('Caught in XacmlStore.changed(): ' +
                ((error && error.message) || error));
      // Swallowed on purpose and logged: the observer's whole job is to dial
      // somebody else, and a failure there must not turn a successful policy
      // write into a 500 for the person who made it.
      log.warn(errorCodes.tag('STS-XACML-0060') +
               'xacml: the repository change observer threw and the change ' +
               'itself was fine: ' + error.message);
    }
    log.debug('Leaving XacmlStore.changed().');
  }

  // Static: see the header — it is called before any instance exists.
  /**
   * Installs the directory functions the repository reads and writes
   * through; filled by `ldap/ldap_server.js` when it loads.
   * @param fns - the directory functions, or null to remove them
   */
  static setDirectory(fns: PolicyDirectory | null | undefined): void {
    const log = helpers.log;
    log.debug('Entering XacmlStore.setDirectory().');
    directory = fns || null;
    log.debug('Leaving XacmlStore.setDirectory(). The repository ' +
              (directory ? 'has its container.' : 'has none.'));
  }

  // WHAT IS CURRENTLY INSTALLED, so that a test which stubs the slot can put
  // back WHAT WAS THERE rather than `null`. `tests/CLAUDE.md` records why that
  // distinction is not pedantry: `run.js` runs every file in one process, so
  // this is one reference shared by the whole run, and restoring `null` is
  // only correct in a process where `ldap/ldap_server.js` was never loaded —
  // which is a fact about the file list rather than about the test. Nothing in
  // the service calls this, exactly as nothing calls
  // `applications.directoryInstalled()`.
  /**
   * Returns the directory functions currently installed, so that a test can
   * put back what was there.
   * @returns the installed directory functions, or null
   */
  directoryInstalled(): PolicyDirectory | null {
    const { log } = this.deps;
    log.debug("Entering XacmlStore.directoryInstalled().");
    log.debug("Leaving XacmlStore.directoryInstalled().");
    return directory;
  }

  private haveDirectory(): boolean {
    const { log } = this.deps;
    log.debug("Entering XacmlStore.haveDirectory().");
    if (directory) {
      log.debug("Leaving XacmlStore.haveDirectory().");
      return true;
    }
    if (!warnedAboutNoDirectory) {
      warnedAboutNoDirectory = true;
      log.warn('xacml: the embedded directory was never loaded, so there is ' +
               'no ou=policies to hold a policy. The PDP answers ' +
               'NotApplicable to everything and the repository is empty. ' +
               'This is the ordinary state of an in-process test that ' +
               'requires only app.js and one module; it is not a failure, ' +
               'and there is no fallback store, deliberately — a policy ' +
               'repository that quietly lived in memory would decide things ' +
               'nobody could find.');
    }
    log.debug("Leaving XacmlStore.haveDirectory().");
    return false;
  }

  // -------------------------------------------------------------------------
  // PARSE, CACHED.
  //
  // The parse INCLUDES static validation (`xacml_xml.js` calls
  // `xacml_validate.js`), so a document that does not typecheck never becomes
  // a usable policy — it is reported at write time and, if it got in some
  // other way, at read time.
  // -------------------------------------------------------------------------
  /**
   * Parses and statically validates a policy document, cached by its
   * SHA-256 digest with a least-recently-used bound of 1024.
   * @param document - the XACML XML document
   * @returns the Policy or PolicySet model
   * @throws the IndeterminateError `xacml_xml.js` raises for a document that
   * does not parse or typecheck
   */
  parseDocument(document: string): any {
    const { log, xml, sha256Hex } = this.deps;
    log.debug('Entering XacmlStore.parseDocument().');
    const digest = sha256Hex(document);
    const cached = parsed.get(digest);
    if (cached) {
      // To the back of the Map's order, which makes the bound below least
      // recently USED rather than least recently parsed.
      parsed.delete(digest);
      parsed.set(digest, cached);
      parsedCount.hit();
      log.debug('Leaving XacmlStore.parseDocument(). Cached.');
      return cached;
    }
    parsedCount.miss();
    const policy = xml.parsePolicy(document);
    cacheRegistry.makeRoom(parsed, MAX_PARSED_POLICIES,
                           { counter: parsedCount });
    parsed.set(digest, policy);
    log.debug('Leaving XacmlStore.parseDocument(). Parsed and cached as ' +
              digest.slice(0, 12) + '.');
    return policy;
  }

  // What the derived attributes should be for a document. One function,
  // called at write time, so the entry and the document cannot drift at the
  // moment they are written — they can still drift afterwards through an
  // `ldapmodify`, which is why the document is the truth and these are only an
  // index.
  /**
   * Returns the attributes a policy entry indexes its document by.
   * @param document - the XACML XML document
   * @returns `{ id, kind, version, combiningAlgId }`
   * @throws as `parseDocument()` does
   */
  describe(document: string): { id: string; kind: string; version: string;
                                combiningAlgId: string } {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.describe().');
    const policy = this.parseDocument(document);
    log.debug('Leaving XacmlStore.describe(). id=' + policy.id);
    return { id: policy.id,
             kind: policy.kind,
             version: policy.version,
             combiningAlgId: policy.combiningAlgId };
  }

  // -------------------------------------------------------------------------
  // READING.
  // -------------------------------------------------------------------------
  /**
   * Lists every policy entry in the current realm.
   * @returns the rows, each with its name, DN, PolicyId, kind, version,
   * combining algorithm, description, enabled and root flags and document;
   * empty when there is no directory
   */
  all(): PolicyRow[] {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.all().');
    if (!this.haveDirectory()) {
      log.debug('Leaving XacmlStore.all(). No directory.');
      return [];
    }
    const rows = directory.allPolicies().map(function (entry) {
      const policy = DomainClasses.XacmlPolicy.fromEntry(entry.attributes);
      return {
        name: entry.name,
        dn: entry.dn,
        id: policy.identifier === undefined ? null : policy.identifier,
        kind: policy.kind || 'Policy',
        version: policy.version || '1.0',
        combiningAlgId: policy.combiningAlgorithm || '',
        description: (policy.description || [])[0] || '',
        // A missing mark is not FALSE: only one that says so disables it.
        enabled: policy.enabled !== false,
        isRoot: policy.isRoot === true,
        document: policy.document || '',
        application: policy.application || null,
        orphanedAt: policy.orphanedAt || null,
        pepRoute: policy.pepRoute || null,
        role: policy.role || null,
        revision: typeof policy.revision === 'number' && policy.revision > 0
          ? policy.revision : null,
        revisionDigest: policy.revisionDigest || ''
      };
    });
    log.debug('Leaving XacmlStore.all(). ' + rows.length + ' policy(ies).');
    return rows;
  }

  // -------------------------------------------------------------------------
  // WHY `all()` READS THROUGH THE CONCEPT, WHICH FINDS AN ATTRIBUTE IN ANY CASE
  // (#1390; `common/domain_map.ts`).
  //
  // RFC 4512: attribute type names are case-insensitive, and this directory
  // normalises them to lower case on the way in. So an entry written with
  // `xacmlPolicyDocument` reads back as `xacmlpolicydocument`, and a reader
  // that asks for the camel-case name it wrote gets `undefined`.
  //
  // That cost a boot here and it failed in the worst available way: `all()`
  // returned rows whose every field was empty, `root()` found no root because
  // `xacmlIsRoot` read as undefined, and the PDP answered NotApplicable to
  // everything — with a repository that plainly had a policy in it and no
  // error anywhere. `federation.js` reads `stored.attributes.fedid` in lower
  // case for exactly this reason; a concept does it in one place so that no
  // read can get it wrong separately.
  // -------------------------------------------------------------------------

  /**
   * Returns one policy entry by name.
   * @param name - the entry name
   * @returns the row, or null when there is none
   */
  read(name: string): PolicyRow | null {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.read(). name=' + name);
    const found = this.all().filter(function (row) {
      return row.name === name;
    })[0] || null;
    log.debug('Leaving XacmlStore.read(). ' +
              (found ? 'Found.' : 'Not found.'));
    return found;
  }

  // -------------------------------------------------------------------------
  // THE POLICIES APPLICATIONS OWN (#564).
  //
  // An application's fine-grained policy is an ordinary entry in this
  // container carrying `xacmlApplication`; the application's own
  // `appFgaPolicy` is the REFERENCE, and `xacml/fga_policies.ts` follows
  // that rather than searching. These two answer the questions the
  // reference cannot: every such policy (the console's list, the pull's
  // withheld names, the orphans an administrator is left to remove), and
  // the live one for an identifier.
  // -------------------------------------------------------------------------
  /**
   * Lists every policy an application owns, orphaned ones included.
   * @returns the rows carrying `xacmlApplication`, by name
   */
  fgaPolicies(): PolicyRow[] {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.fgaPolicies().');
    const rows = this.all().filter(function (row) {
      return !!row.application;
    }).sort(function (a, b) {
      return a.name < b.name ? -1 : (a.name > b.name ? 1 : 0);
    });
    log.debug('Leaving XacmlStore.fgaPolicies(). ' + rows.length + '.');
    return rows;
  }

  /**
   * Returns the policy an application owns now: the one carrying its
   * identifier in `xacmlApplication` and not marked orphaned. An orphan
   * left by an earlier application of the same identifier is never it.
   * @param identifier - the application's identifier
   * @returns the row, or null; the first by name if, against every door
   * here, there are several
   */
  fgaPolicyFor(identifier: string): PolicyRow | null {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.fgaPolicyFor().');
    const found = this.fgaPolicies().filter(function (row) {
      return row.application === String(identifier) && !row.orphanedAt;
    })[0] || null;
    log.debug('Leaving XacmlStore.fgaPolicyFor(). ' +
              (found ? found.name : 'None.'));
    return found;
  }

  // -------------------------------------------------------------------------
  // THE ROOT, AND THE REPOSITORY BEHIND IT.
  //
  // A PDP evaluates ONE document and reaches the rest through
  // `PolicyIdReference`. So the repository has a root, and this is where
  // "which one" is answered — as an explicit `xacmlIsRoot` rather than by a
  // rule like "the only PolicySet" or "the first one", both of which change
  // their answer when somebody adds a second policy and neither of which
  // anybody can see.
  //
  // **AN APPLICATION'S FINE-GRAINED POLICY IS NOT A CANDIDATE (#564)**, and
  // the fallback below is why it has to be said here rather than only at
  // the write: every application created gets one, ENABLED, so a realm
  // holding one ordinary policy and one application would hold two enabled
  // policies and "the only enabled policy" would stop answering — a realm
  // whose root had been obvious would decide NotApplicable to everything
  // the moment somebody registered a client. A row carrying
  // `xacmlApplication` is therefore invisible to both halves, including one
  // somebody flagged `xacmlIsRoot` with an `ldapmodify`, which `write()`
  // refuses (STS-FGA-0001) and LDAP cannot be stopped from doing.
  //
  // **A POLICY GENERATED FOR A REVERSE-PROXY ROUTE IS NOT ONE EITHER
  // (#1760)**, for the same fallback: saving one route's simple or public
  // choice writes one, enabled, so a realm whose only policy is a route's
  // would otherwise have made that route's policy the PDP's root.
  // -------------------------------------------------------------------------
  /**
   * Returns the repository's root: the one enabled policy flagged root, or
   * the only enabled policy when none is flagged. A policy an application
   * owns (`xacmlApplication`) is never either.
   * @returns the root row, or null when there is none or more than one
   */
  root(): PolicyRow | null {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.root().');
    const enabled = this.all().filter(function (row) {
      return row.enabled && !XacmlStore.owned(row) && !row.pepRoute;
    });
    const roots = enabled.filter(function (row) {
      return row.isRoot;
    });
    if (roots.length === 1) {
      log.debug('Leaving XacmlStore.root(). ' + roots[0].id);
      return roots[0];
    }
    if (roots.length > 1) {
      // Refused rather than resolved. Two roots is a repository whose answer
      // depends on iteration order, and a PDP that picked one would decide
      // consistently and arbitrarily.
      log.debug('Leaving XacmlStore.root(). More than one.');
      return null;
    }
    if (enabled.length === 1) {
      // The one unambiguous convenience: a repository holding exactly one
      // enabled policy has an obvious root, and demanding the flag there would
      // make the simplest possible setup fail for a reason that reads as a
      // bug.
      log.debug('Leaving XacmlStore.root(). The only enabled policy.');
      return enabled[0];
    }
    log.debug('Leaving XacmlStore.root(). None.');
    return null;
  }

  // Every enabled policy keyed by its PolicyId, which is what `xacml_pdp.js`
  // resolves a `PolicyIdReference` against. Built per decision rather than
  // held, because the directory is the store and a cached map is a second copy
  // of it.
  //
  // AN APPLICATION'S FINE-GRAINED POLICY IS LEFT OUT (#564), for two
  // reasons. Its PolicyId is derived from the application's identifier,
  // which an application's administrator chose, so a root that references
  // it would hand that administrator a say in the realm's root decision;
  // and an orphaned policy and its successor share that PolicyId (both are
  // derived from the same identifier), so the map would answer for
  // whichever the directory happened to iterate last.
  /**
   * Builds the map a `PolicyIdReference` is resolved against: every enabled
   * policy that parses, keyed by its PolicyId. A policy that does not parse
   * is left out and logged, and so is every policy an application owns.
   * @param withhold - policy NAMES (compared without case) left out as
   *   well: an embedded PEP's closure leaves out this service's own four
   *   (access, issuance, risk response, signal response; #2027, #2662),
   *   and AuthZEN's decision about an application that
   *   enforces fine-grained authorization resolves against the same set,
   *   so the two modes answer alike (#1206)
   * @returns PolicyId to parsed policy model
   */
  repository(withhold?: string[]): Record<string, any> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.repository().');
    const left = (withhold || []).map(function (one) {
      return String(one).toLowerCase();
    });
    const map = {};
    this.all().forEach(function (row) {
      if (!row.enabled || !row.id || XacmlStore.owned(row) ||
          left.indexOf(String(row.name).toLowerCase()) >= 0) {
        return;
      }
      try {
        // An own member, `__proto__` included (2026-11-12): the PDP reads a
        // reference through `common/own_members.ts`, and an assignment of
        // `__proto__` would make the policy the map's PROTOTYPE instead.
        ownMembers.put(map, row.id, self.parseDocument(row.document));
      } catch (error) {
        log.debug('Caught in XacmlStore.repository(): ' +
                  ((error && error.message) || error));
        // A policy that does not parse is left OUT of the repository rather
        // than taking the whole decision down. It is not silent: a reference
        // to it is then unresolvable, which `xacml_pdp.js` reports as
        // Indeterminate naming the reference — and the console shows the
        // parse error on the policy itself.
        log.warn(errorCodes.tag('STS-XACML-0058') +
                 'xacml: policy "' + row.name + '" is in the repository and ' +
                 'does not parse, so nothing can reference it: ' +
                 error.message);
      }
    });
    log.debug('Leaving XacmlStore.repository(). ' + Object.keys(map).length +
              ' entry(ies).');
    return map;
  }

  // -------------------------------------------------------------------------
  // WRITING.
  //
  // The document is VALIDATED before it is written. A repository that accepts
  // a policy which does not typecheck is a repository whose next decision is
  // Indeterminate for a reason nobody will connect to the save that caused it
  // — so the refusal happens at the moment somebody can still fix it.
  // -------------------------------------------------------------------------
  /**
   * Validates a policy document and writes it as a directory entry, then
   * tells the change observer.
   * @param name - the entry name, 1 to 128 letters, digits, dots, dashes or
   * underscores
   * @param document - the XACML XML document
   * @param options - `enabled` (default true), `isRoot`, `description` and
   * `security`: a security administrator asks, which an entry that decides
   * standing approvals needs
   * @returns `{ ok: true, id, kind }`, or `{ ok: false, why }` carrying its
   * error code for no directory, a bad name, a document that does not
   * validate (with its `problems`), a second root or a refused entry
   */
  write(name: string, document: string,
        options?: WriteOptions | null): WriteResult {
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.write(). name=' + name);
    const limited = ProtectedFields.limitRefusal({ write: 'policy' });
    if (limited) {
      log.debug('Leaving XacmlStore.write(). It limits agents.');
      return errorCodes.mark({ ok: false, why: limited.errors.join(' ') },
                             errorCodes.codeOf(limited));
    }
    const settings = options || {};
    if (!this.haveDirectory()) {
      log.debug('Leaving XacmlStore.write(). No directory.');
      return errorCodes.mark({ ok: false,
                               why: 'There is no embedded directory, so ' +
                                    'there is nowhere to put a policy.' },
                             'STS-XACML-0026');
    }
    if (!name || !/^[A-Za-z0-9._-]{1,128}$/.test(name)) {
      log.debug('Leaving XacmlStore.write(). Bad name.');
      return errorCodes.mark({ ok: false,
                               why: 'A policy name is 1 to 128 characters of ' +
                               'letters, digits, dot, dash or underscore. It ' +
                               'names the DIRECTORY ENTRY; the PolicyId ' +
                               'inside the document is a separate thing and ' +
                               'may be any URI.' }, 'STS-XACML-0029');
    }
    if (settings.security !== true && this.standingChange(name, document,
        settings.enabled !== false)) {
      log.debug('Leaving XacmlStore.write(). A security administrator\'s.');
      return errorCodes.mark({ ok: false,
               why: 'Only a Security Administrator may make this change: ' +
                    StandingPolicy.WHY + '.' }, 'STS-API-0138');
    }
    let described;
    try {
      described = this.describe(document);
    } catch (error) {
      log.debug('Caught in XacmlStore.write(): ' +
                ((error && error.message) || error));
      log.debug('Leaving XacmlStore.write(). The document was refused.');
      return errorCodes.mark({ ok: false, why: error.message,
               problems: (error.xacmlDetail && error.xacmlDetail.problems) ||
                         null }, 'STS-XACML-0028');
    }
    // A REGEXP-MATCH PATTERN OF THE EXPONENTIAL SHAPE IS REFUSED AT THE
    // SAVE (#2220, ASVS 5.0.0 1.3.12) — `xacml_validate.js`'s
    // `patternProblemsIn()`, argued there. Only a document that CHANGED: the
    // doors that rewrite a stored policy unchanged (enable, disable, the
    // root demotion) must still work on one stored before the rule, which
    // goes Indeterminate at the evaluation rather than refusing a toggle.
    const stored = this.all().filter(function (row) {
      return row.name === name;
    })[0] || null;
    if (!stored || stored.document !== document) {
      const patterns = this.deps.patternProblemsIn(
        this.parseDocument(document));
      if (patterns.length) {
        log.debug('Leaving XacmlStore.write(). An unsafe pattern.');
        return errorCodes.mark({ ok: false,
                 why: 'The policy "' + described.id + '" carries a regular ' +
                      'expression this service does not evaluate: ' +
                      patterns.join(' '),
                 problems: patterns }, 'STS-XACML-0338');
      }
    }
    // THE OWNER AND THE ORPHAN MARK ARE KEPT UNLESS THE CALLER SAYS
    // OTHERWISE (#564). `writePolicy()` REPLACES the entry, and every door
    // that rewrites a policy — the editor's save, enable and disable, the
    // root demotion in set-root — passes the document and the flags it read
    // and nothing else; were they not carried forward here, editing an
    // application's policy once in the editor would silently turn it into
    // an ordinary policy, eligible as the root and sent to every remote PEP.
    // They are facts about the deployment, as `xacmlEnabled` is, so they
    // live beside it and not in the document.
    const before = stored;
    const application = settings.application !== undefined
      ? (settings.application ? String(settings.application) : null)
      : (before ? before.application : null);
    const orphanedAt = settings.orphanedAt !== undefined
      ? (settings.orphanedAt ? String(settings.orphanedAt) : null)
      : (before ? before.orphanedAt : null);
    const pepRoute = settings.pepRoute !== undefined
      ? (settings.pepRoute ? String(settings.pepRoute) : null)
      : (before ? before.pepRoute : null);
    const role = settings.role !== undefined
      ? (settings.role ? String(settings.role) : null)
      : (before ? before.role : null);
    if (settings.isRoot && role) {
      log.debug('Leaving XacmlStore.write(). A role\'s policy as the root.');
      return errorCodes.mark({ ok: false,
               why: 'Policy "' + name + '" belongs to the role "' + role +
                    '" (xacmlRole) and decides who may be offered that ' +
                    'dynamic role at sign-in. It cannot be the root of ' +
                    'this repository; make an ordinary policy the root ' +
                    'instead.' }, 'STS-XACML-0310');
    }
    if (settings.isRoot && pepRoute) {
      log.debug('Leaving XacmlStore.write(). A route\'s policy as the root.');
      return errorCodes.mark({ ok: false,
               why: 'Policy "' + name + '" was generated for the remote ' +
                    'PEP route ' + pepRoute + ' (xacmlPepRoute) and decides ' +
                    'that route alone. It cannot be the root of this ' +
                    'repository; make an ordinary policy the root instead.' },
               'STS-XACML-0267');
    }
    if (settings.isRoot && application) {
      log.debug('Leaving XacmlStore.write(). An application\'s policy as ' +
                'the root.');
      return errorCodes.mark({ ok: false,
               why: 'Policy "' + name + '" belongs to the application "' +
                    application + '" (xacmlApplication) and decides that ' +
                    'application\'s authorization details. It cannot be ' +
                    'the root of this repository; make an ordinary policy ' +
                    'the root instead.' }, 'STS-FGA-0001');
    }
    // TWO ROOTS IS REFUSED AT WRITE TIME rather than reported at decision
    // time, for the reason `root()` gives: a repository with two roots answers
    // arbitrarily, and the moment to say so is while somebody is looking.
    if (settings.isRoot) {
      const clash = this.all().filter(function (row) {
        return row.isRoot && row.name !== name;
      })[0];
      if (clash) {
        log.debug('Leaving XacmlStore.write(). A root already exists.');
        return errorCodes.mark({ ok: false,
                 why: 'Policy "' + clash.name + '" is already the root of ' +
                      'this repository. A PDP evaluates one document and ' +
                      'reaches the rest through PolicyIdReference, so there ' +
                      'is exactly one root. Clear the flag there first.' },
                 'STS-XACML-0030');
      }
    }
    const attributes: Record<string, any> = {
      objectClass: ['top', 'xacmlPolicy'],
      xacmlPolicyId: described.id,
      xacmlPolicyDocument: document,
      xacmlVersion: described.version,
      xacmlKind: described.kind,
      xacmlCombiningAlgId: described.combiningAlgId,
      xacmlEnabled: settings.enabled === false ? 'FALSE' : 'TRUE',
      xacmlIsRoot: settings.isRoot ? 'TRUE' : 'FALSE'
    };
    if (settings.description) {
      attributes.description = String(settings.description);
    }
    if (application) {
      attributes.xacmlApplication = application;
    }
    if (orphanedAt) {
      attributes.xacmlOrphanedAt = orphanedAt;
    }
    if (pepRoute) {
      attributes.xacmlPepRoute = pepRoute;
    }
    if (role) {
      attributes.xacmlRole = role;
    }
    // THE REVISION IS CARRIED FORWARD (#2352), as the owner marks are,
    // because `writePolicy()` REPLACES the entry: dropping it would make
    // every rewrite — a save of the same document, an enable of an enabled
    // policy — a change. The digest beside it says what it was assigned
    // for, so a write that DID change something is told apart by the
    // reconcile below and given the next revision.
    if (before && before.revision) {
      attributes.xacmlRevision = String(before.revision);
      attributes.xacmlRevisionDigest = before.revisionDigest;
    }
    const written = directory.writePolicy(name, attributes);
    if (written) {
      this.changed('policy "' + name + '" was written');
    }
    log.debug('Leaving XacmlStore.write(). ' +
              (written ? 'Written.' : 'Refused.'));
    return written ? { ok: true, id: described.id, kind: described.kind }
                   : errorCodes.mark({ ok: false,
                                       why: 'The directory refused the ' +
                                            'entry. The container may be at ' +
                                            'its maximum.' },
                                     'STS-XACML-0027');
  }

  /**
   * Whether a write would change what decides standing approvals (#3028):
   * the entry decides them before it or after it, and its document, its name
   * or whether it is enabled would differ. The name is compared as the
   * directory compares it, in any case.
   *
   * @param name - the entry's name
   * @param document - its document after the write, or null when it goes or
   *   the document is not known
   * @param enabled - whether it is enabled after the write
   * @returns whether it would
   */
  standingChange(name: string, document: string | null,
                 enabled?: boolean): boolean {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.standingChange(). name=' + name);
    const wanted = String(name).toLowerCase();
    const before = this.all().filter(function (row) {
      return row.name.toLowerCase() === wanted;
    })[0] || null;
    const same = !!before && before.name === name &&
      before.document === document && before.enabled === enabled;
    const yes = !same && (!!before || document !== null) &&
      StandingPolicy.guards([name], [before && before.document, document]);
    log.debug('Leaving XacmlStore.standingChange(). ' + yes);
    return yes;
  }

  /**
   * Deletes a policy entry, then tells the change observer.
   * @param name - the entry name
   * @param options - `security`, as `write()` takes it
   * @returns true when an entry was removed
   */
  remove(name: string, options?: { security?: boolean }): boolean {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.remove(). name=' + name);
    if (ProtectedFields.limitRefusal({ write: 'policy' })) {
      log.debug('Leaving XacmlStore.remove(). It limits agents.');
      return false;
    }
    if (!this.haveDirectory()) {
      log.debug('Leaving XacmlStore.remove(). No directory.');
      return false;
    }
    if (!(options && options.security === true) &&
        this.standingChange(name, null)) {
      log.warn(this.deps.errorCodes.tag('STS-API-0138') + 'xacml: the ' +
               'policy "' + name + '" was not removed: ' +
               StandingPolicy.WHY + '.');
      log.debug('Leaving XacmlStore.remove(). A security administrator\'s.');
      return false;
    }
    const removed = directory.deletePolicy(name);
    if (removed) {
      this.changed('policy "' + name + '" was removed');
    }
    log.debug('Leaving XacmlStore.remove(). ' +
              (removed ? 'Removed.' : 'Not there.'));
    return removed;
  }

  // -------------------------------------------------------------------------
  // REVISIONS (#2352; rcbj, 2026-11-30: "Every policy document should have
  // a version # attached to it. Make sure we're dealing with the most recent
  // version of each." — a SERVER-ASSIGNED revision, not the XACML Version
  // attribute, which an author writes and nothing makes rise).
  //
  // **ONE COUNTER PER REALM, SHARED BY EVERY PROCESS AND NODE**:
  // `cluster_counters.next()`, scope `xacml.policy-revision`, kept in the
  // global tier where there are cells (`persistence/tiers.js`). A number is
  // handed out once and every number is above every one handed out before,
  // so a revision is never reused. Where the store keeps no counter (memory,
  // ldif) the directory's own record is the floor it starts above.
  //
  // **EACH ENTRY RECORDS THE REVISION OF ITS LAST CHANGE** (`xacmlRevision`)
  // and the digest of what that revision was assigned for
  // (`xacmlRevisionDigest`): the name, the document, the enabled and root
  // flags and the owners (application, route, role) — what can change a
  // decision or what a PEP is sent; the description and the orphan mark
  // cannot, and are left out so they number nothing. **THE CONTAINER
  // RECORDS THE REPOSITORY'S** (`xacmlRepositoryRevision`,
  // `xacmlRepositoryDigest` on `ou=policies`): the revision answered, and a
  // digest over every entry's name and content digest, which is how a
  // DELETION — which leaves no entry to say so — still raises it.
  //
  // **A CHANGE IS FOUND BY ITS DIGEST, NOT BY THE DOOR THAT MADE IT**, the
  // sync token's argument (`xacml/CLAUDE.md`): an `ldapmodify` on 389 or an
  // LDIF restore never enters this file. The reconcile numbers everything
  // that moved with ONE new revision, after every write and removal through
  // this store (`changed()`, after the turn) and before every answer that
  // reports a revision (`settle()`): the PEP pull in every scope and
  // `GET /xacml/policies`. That is also THE BACKFILL of entries from before
  // revisions. There is no timer.
  //
  // **A POLL THAT CHANGES NOTHING COSTS O(1)** (rcbj: per-operation cost
  // must not grow with the directory). The state is CACHED per realm, keyed
  // on the directory's clock for `ou=policies` (`policyGeneration()`, the
  // subtree clock `entriesUnder()` already keys its listing on, which every
  // write under the container moves) and the container's two attributes:
  // a pull, a heartbeat, a listing that change nothing read one key and the
  // cache, and no entry is parsed or digested (`tests/
  // xacml_policy_revisions.js` C1 counts them).
  //
  // **THE ANSWERED REVISION NEVER DECREASES.** An LDIF restore of an older
  // `ou=policies` brings back entries and a container whose digests match
  // themselves; an `ldapmodify` can lower `xacmlRepositoryRevision` or raise
  // an entry's `xacmlRevision`. Neither looks pending by digest. So whenever
  // the clock moves, the realm counter's HIGH-WATER MARK is read once
  // (`cluster_counters.highest()`, one statement per directory change, never
  // per poll) and kept per realm; a recorded repository revision BELOW it is
  // a rollback, and an entry revision ABOVE it a forgery, and either is
  // re-stamped above the mark — a rollback on EVERY entry, so the restored
  // content is the newest a PEP can hold, not an older revision of a document
  // it already has a higher one of.
  //
  // **ONE NUMBER IS NEVER ANSWERED FOR TWO SETS.** Two processes that see the
  // same change (a write in one request worker, the PEP's pull it nudged in
  // another) race for a claim on the realm, the repository digest and the
  // recorded revision (`cluster_claims.js`, thirty seconds). The loser WAITS
  // for the holder's stamp to reach it — re-reading every
  // REVISION_POLL_MS, taking the claim over when it lapses (a holder that
  // died) — for at most REVISION_WAIT_MS; past that it answers UNSETTLED,
  // and the pull is 503 with Retry-After (STS-XACML-0352), never changed
  // content under the previous number. In one process a realm's reconciles
  // are a queue.
  // -------------------------------------------------------------------------
  /**
   * The digest of what a policy's revision is assigned for: its name,
   * document, enabled and root flags and its owners. The description and
   * the orphan mark change no decision and are not in it.
   *
   * @param row - the row, as `all()` answers it
   * @returns the digest, hex
   */
  contentDigestOf(row: PolicyRow): string {
    const { log, sha256Hex } = this.deps;
    log.debug('Entering XacmlStore.contentDigestOf().');
    const digest = sha256Hex(JSON.stringify([
      row.name, row.document, row.enabled, row.isRoot,
      row.application, row.pepRoute, row.role]));
    log.debug('Leaving XacmlStore.contentDigestOf().');
    return digest;
  }

  // The cache key of the realm's revision state: the directory's clock for
  // ou=policies and the container's two revision attributes, which a write
  // of the container itself (not under it) does not move the clock for. ''
  // where the directory offers no clock (a test's double), which is never
  // cached.
  private generationKey(container: any): string {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.generationKey().');
    if (!directory || typeof directory.policyGeneration !== 'function') {
      log.debug('Leaving XacmlStore.generationKey(). No clock.');
      return '';
    }
    // Through its concept (#1390), as `revisionState()` reads it: one
    // entry, so O(1) whatever the repository holds.
    const recorded: any = container
      ? DomainClasses.XacmlPolicyRepository.fromEntry(container.attributes)
      : {};
    const key = String(directory.policyGeneration()) + '|' +
      String(recorded.revision === undefined ? '' : recorded.revision) +
      '|' + String(recorded.digest || '') + '|' + (container ? 'c' : '-');
    log.debug('Leaving XacmlStore.generationKey().');
    return key;
  }

  /**
   * What the repository's revisions are as the directory records them now:
   * the repository revision answered (the container's, or with no container
   * the highest an entry carries), the digest it was assigned for, the
   * digest of the repository now, and whether a reconcile has work to do —
   * a digest moved, or a revision outside what the realm's counter has
   * handed out. Cached per realm on the directory's clock.
   *
   * @returns the state; revision 0 where there is no directory
   */
  revisionState(): RevisionState {
    const self = this;
    const { log, sha256Hex } = this.deps;
    log.debug('Entering XacmlStore.revisionState().');
    if (!directory || typeof directory.policyRepository !== 'function') {
      log.debug('Leaving XacmlStore.revisionState(). No revisions here.');
      return { revision: 0, digest: '', fingerprint: '', pending: false,
               key: '', rollback: false, forged: [] };
    }
    const realmId = realms.currentId();
    const container = directory.policyRepository();
    const key = this.generationKey(container);
    const mark = highWater.get(realmId) || 0;
    const held = key ? stateCache.get(realmId) : null;
    if (held && held.key === key && held.mark === mark) {
      log.debug('Leaving XacmlStore.revisionState(). Cached.');
      return held.state;
    }
    let highest = 0;
    let pending = false;
    const forged: string[] = [];
    const parts = this.all().map(function (row) {
      const digest = self.contentDigestOf(row);
      if (!row.revision || row.revisionDigest !== digest) {
        pending = true;
      } else {
        if (mark && row.revision > mark) {
          // Above anything the counter handed out: written by hand.
          forged.push(row.name);
          pending = true;
        }
        if (row.revision > highest) {
          highest = row.revision;
        }
      }
      return row.name + ' ' + digest;
    }).sort();
    const fingerprint = sha256Hex(parts.join('\n'));
    const recorded: any = container
      ? DomainClasses.XacmlPolicyRepository.fromEntry(container.attributes)
      : {};
    const recordedRevision = typeof recorded.revision === 'number'
      ? recorded.revision : 0;
    const revision = container ? recordedRevision : highest;
    const digest = recorded.digest || '';
    // NO CONTAINER, NO REPOSITORY RECORD: a realm being removed, or a test's
    // double with entries only. Only the entries can then be pending, or
    // every read would take a number for a record nobody can write.
    if (container && (digest !== fingerprint || recordedRevision < highest)) {
      pending = true;
    }
    const rollback = !!container && mark > 0 && recordedRevision < mark;
    if (rollback) {
      pending = true;
    }
    const state: RevisionState = { revision: revision, digest: digest,
      fingerprint: fingerprint, pending: pending, key: key,
      rollback: rollback, forged: forged };
    if (key) {
      stateCache.set(realmId, { key: key, mark: mark, state: state });
    }
    log.debug('Leaving XacmlStore.revisionState(). ' + revision +
              (pending ? ', a change to number.' : '.'));
    return state;
  }

  /**
   * The repository's revision as the directory records it now (#2352).
   * Settle first (`settle()`) to have every change numbered.
   *
   * @returns the revision, 0 where there is no directory
   */
  revision(): number {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.revision().');
    const revision = this.revisionState().revision;
    log.debug('Leaving XacmlStore.revision(). ' + revision);
    return revision;
  }

  // Starts a reconcile of the ambient realm and does not wait for it. Never
  // throws into the write that called it.
  private reconcileSoon(): void {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.reconcileSoon().');
    this.settle().then(null, function (e) {
      log.debug('Caught in XacmlStore.reconcileSoon(): ' +
                ((e && e.message) || e));
    });
    log.debug('Leaving XacmlStore.reconcileSoon().');
  }

  /**
   * Numbers every change of the ambient realm's repository not yet numbered
   * and resolves the repository revision once it has (#2352). See
   * `settle()`, which also says whether it is settled.
   *
   * @returns the repository revision after the reconcile
   */
  settleRevisions(): Promise<number> {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.settleRevisions().');
    log.debug('Leaving XacmlStore.settleRevisions().');
    return this.settle().then(function (settled) {
      return settled.revision;
    });
  }

  /**
   * Numbers every change of the ambient realm's repository not yet numbered
   * (#2352) and resolves `{ revision, settled }`. `settled` is false when
   * the revision could not be made to describe the repository — another
   * process holds the change, or the counter could not be asked and a
   * change is pending (STS-XACML-0349) — and an answer must then not carry
   * `revision` with this content. Never rejects. A poll that changes
   * nothing resolves at once, with no store round trip.
   *
   * **ONE FLIGHT PER REALM (#2376).** Every caller while a reconcile of the
   * realm runs shares it, rather than queueing one more behind it: under a
   * dead claim holder a queue made every pull in the process wait out every
   * pull before it. The flight runs again, at most FLIGHT_ROUNDS times, while
   * something it did not number is pending — a write made while it ran.
   *
   * **A CALLER MAY BOUND ITS OWN WAIT** (`waitMs`): past it the call resolves
   * unsettled at once and the flight goes on in the background — the claim
   * takeover included — for the next caller to find finished.
   *
   * @param waitMs - the longest this caller waits; none waits for the flight
   * @returns the revision and whether it describes the repository
   */
  settle(waitMs?: number): Promise<{ revision: number; settled: boolean }> {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.settle().');
    const realmId = realms.currentId();
    let flight = reconciling.get(realmId);
    if (!flight) {
      const state = this.revisionState();
      if (!state.pending &&
          (!state.key || checkedAt.get(realmId) === state.key)) {
        log.debug('Leaving XacmlStore.settle(). Nothing to number.');
        return Promise.resolve({ revision: state.revision, settled: true });
      }
      flight = this.startFlight(realmId);
    }
    if (!(Number(waitMs) > 0)) {
      log.debug('Leaving XacmlStore.settle(). Joined the flight.');
      return flight;
    }
    const self = this;
    log.debug('Leaving XacmlStore.settle(). Joined the flight, bounded.');
    return new Promise(function (resolve) {
      // A per-request bound on one wait, cleared when the flight lands: not
      // periodic work (`tests/no_periodic_timers.js`).
      const timer = setTimeout(function () {
        realms.run(realmId, function () {
          resolve({ revision: self.revisionState().revision,
                    settled: false });
        });
      }, Number(waitMs));
      if (timer && typeof timer.unref === 'function') {
        timer.unref();
      }
      flight.then(function (settled) {
        clearTimeout(timer);
        resolve(settled);
      });
    });
  }

  /**
   * `settle()` with the wait an answer may spend, REQUEST_WAIT_MS (#2376).
   *
   * @returns the revision and whether it describes the repository
   */
  settleForAnswer(): Promise<{ revision: number; settled: boolean }> {
    const { log } = this.deps;
    log.debug('Entering XacmlStore.settleForAnswer().');
    log.debug('Leaving XacmlStore.settleForAnswer().');
    return this.settle(REQUEST_WAIT_MS);
  }

  // The one flight of a realm: rounds of `reconcileNow()` while something is
  // pending that the last round did not number, then the answer.
  private startFlight(realmId: string):
      Promise<{ revision: number; settled: boolean }> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.startFlight(). realm=' + realmId);
    let rounds = 0;
    const round = function (): Promise<boolean> {
      rounds += 1;
      return realms.run(realmId, function () {
        return self.reconcileNow(realmId);
      }).then(function (done: boolean) {
        const again = done !== false && rounds < FLIGHT_ROUNDS &&
          realms.run(realmId, function () {
            return self.revisionState().pending;
          });
        return again ? round() : done;
      });
    };
    const flight = round().then(null, function (e) {
      log.debug('Caught in XacmlStore.startFlight(): ' +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-XACML-0349') + 'xacml: the policy ' +
               'repository\'s revisions could not be reconciled: ' +
               ((e && e.message) || e));
      return false;
    }).then(function (done) {
      if (reconciling.get(realmId) === flight) {
        reconciling.delete(realmId);
      }
      return realms.run(realmId, function () {
        const now = self.revisionState();
        return { revision: now.revision,
                 settled: done !== false && !now.pending };
      });
    });
    reconciling.set(realmId, flight);
    log.debug('Leaving XacmlStore.startFlight().');
    return flight;
  }

  // THE COUNTER'S HIGH-WATER MARK, read once per move of the realm's clock:
  // what a recorded revision is checked against for a rollback or a forgery.
  private checkHighWater(realmId: string): Promise<boolean> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.checkHighWater(). realm=' + realmId);
    const key = this.revisionState().key;
    if (!key || checkedAt.get(realmId) === key) {
      log.debug('Leaving XacmlStore.checkHighWater(). Current.');
      return Promise.resolve(true);
    }
    // A STORE OUTAGE IS NOT A POLICY CHANGE (#2376). The clock moves for
    // many reasons; when nothing in ou=policies is pending and a mark was
    // read here before, the state it was read for still stands, and is
    // served. With a change pending, or no mark ever read, nothing can be
    // promised, and the answer is unsettled.
    const servable = function (): boolean {
      return !self.revisionState().pending && checkedAt.has(realmId);
    };
    // AND IT IS ASKED ABOUT ONCE AN INTERVAL, NOT ONCE A POLL: after a
    // failure the record is served without asking again for
    // OUTAGE_RETRY_MS. A pending change still asks, since only the mark can
    // number it.
    if ((outageUntil.get(realmId) || 0) > Date.now() && servable()) {
      log.debug('Leaving XacmlStore.checkHighWater(). The store failed ' +
                'lately; the revision recorded is served.');
      return Promise.resolve(true);
    }
    const counters: typeof import('../cluster/cluster_counters') =
      require('../cluster/cluster_counters');
    // A STORE THAT HANGS rather than fails is given HIGHEST_TIMEOUT_MS, then
    // treated as failed; the read itself is left to finish or not.
    const asked = counters.highest({ scope: REVISION_SCOPE,
                                     key: 'repository', realm: realmId });
    let timer: any = null;
    const bounded = new Promise(function (resolve) {
      // A per-operation timeout, cleared when the read lands: not periodic
      // work (`tests/no_periodic_timers.js`).
      timer = setTimeout(function () {
        resolve({ ok: false, reason: 'store',
                  why: 'no answer in ' + HIGHEST_TIMEOUT_MS + ' ms' });
      }, HIGHEST_TIMEOUT_MS);
      if (timer && typeof timer.unref === 'function') {
        timer.unref();
      }
      asked.then(function (read: any) {
        clearTimeout(timer);
        resolve(read);
      }, function (e) {
        log.debug('Caught in XacmlStore.checkHighWater(): ' +
                  ((e && e.message) || e));
        clearTimeout(timer);
        resolve({ ok: false, reason: 'store',
                  why: (e && e.message) || String(e) });
      });
    });
    log.debug('Leaving XacmlStore.checkHighWater(). Asking the counter.');
    return bounded.then(function (read: any) {
      return realms.run(realmId, function () {
        if (!read || !read.ok) {
          outageUntil.set(realmId, Date.now() + OUTAGE_RETRY_MS);
          const served = servable();
          log.warn(errorCodes.tag('STS-XACML-0349') + 'xacml: the policy ' +
                   'revision counter could not be read (' +
                   ((read && read.why) || 'no answer') + '); ' +
                   (served ? 'no policy change is pending, so the revision ' +
                             'recorded is served, and the counter is asked ' +
                             'again in ' + OUTAGE_RETRY_MS + ' ms.'
                           : 'a rollback of ou=policies could not be ruled ' +
                             'out, so the answer is unsettled.'));
          return served;
        }
        outageUntil.delete(realmId);
        noteHighWater(realmId, Number(read.highest) || 0);
        checkedAt.set(realmId, key);
        return true;
      });
    });
  }


  // One reconcile of one realm, inside it. Resolves false when it could not
  // number what is pending. See the block above.
  private reconcileNow(realmId: string): Promise<boolean> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.reconcileNow(). realm=' + realmId);
    const claims: typeof import('../cluster/cluster_claims') =
      require('../cluster/cluster_claims');
    const counters: typeof import('../cluster/cluster_counters') =
      require('../cluster/cluster_counters');
    const deadline = Date.now() + REVISION_WAIT_MS;
    const attempt = function (): Promise<boolean> {
      return self.checkHighWater(realmId).then(function (checked) {
        if (!checked) {
          return false;
        }
        const before = self.revisionState();
        if (!before.pending) {
          return true;
        }
        let handle: any = null;
        return claims.claim({
          scope: REVISION_SCOPE, realm: realmId, ttlMs: REVISION_CLAIM_MS,
          value: realmId + '\n' + before.fingerprint + '\n' + before.revision
        }).then(function (claimed: any): Promise<boolean> | boolean {
          if (!claimed || !claimed.ok) {
            if (claimed && claimed.reason === 'store') {
              log.warn(errorCodes.tag('STS-XACML-0349') + 'xacml: a policy ' +
                       'revision could not be claimed: ' + claimed.why);
              return false;
            }
            // ANOTHER PROCESS IS NUMBERING THIS VERY CHANGE: wait for its
            // stamp to reach this one, and take the claim over if it lapses.
            if (Date.now() >= deadline) {
              log.warn(errorCodes.tag('STS-XACML-0352') + 'xacml: another ' +
                       'process held this policy change for ' +
                       REVISION_WAIT_MS + ' ms without its revision ' +
                       'reaching this one; the answer is unsettled.');
              return false;
            }
            return new Promise(function (resolve) {
              // A retry delay inside one operation, bounded by the deadline:
              // not periodic work (`tests/no_periodic_timers.js`).
              setTimeout(resolve, REVISION_POLL_MS);
            }).then(function () {
              return realms.run(realmId, attempt);
            });
          }
          handle = claimed.handle;
          const floor = Math.max(before.revision,
                                 highWater.get(realmId) || 0);
          return counters.next({ scope: REVISION_SCOPE, key: 'repository',
                                 realm: realmId, floor: floor })
            .then(function (taken: any) {
              if (!taken.ok) {
                log.warn(errorCodes.tag('STS-XACML-0349') + 'xacml: no ' +
                         'policy revision could be taken from the counter (' +
                         taken.reason + ': ' + taken.why + '); the change ' +
                         'stands and is numbered at the next reconcile.');
                return claims.release(handle).then(function () {
                  return false;
                });
              }
              noteHighWater(realmId, taken.value);
              const refused = self.stampRevision(taken.value,
                                                 before.rollback);
              // The clock moved by the stamp; this process wrote it, so the
              // mark just taken is the one to check it against.
              checkedAt.set(realmId, self.revisionState().key);
              if (refused) {
                // Numbered again by the next reconcile, which must not
                // find this change's claim still held.
                return claims.release(handle).then(function () {
                  return false;
                });
              }
              return true;
            });
        });
      });
    };
    log.debug('Leaving XacmlStore.reconcileNow().');
    return attempt();
  }

  // Writes revision `revision` on every entry whose content moved since its
  // own was assigned — on EVERY entry after a rollback — and on the
  // container. Read again here, after the awaits: a change made while the
  // number was being taken is in this revision too, which is still above
  // everything before it.
  private stampRevision(revision: number, everything: boolean): number {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.stampRevision(). ' + revision);
    const rows = this.all();
    const mark = highWater.get(realms.currentId()) || 0;
    let refused = 0;
    let stamped = 0;
    rows.forEach(function (row) {
      const digest = self.contentDigestOf(row);
      if (!everything && row.revision && row.revisionDigest === digest &&
          (!mark || row.revision <= mark)) {
        return;
      }
      if (directory.stampPolicy(row.name, {
        xacmlRevision: String(revision), xacmlRevisionDigest: digest })) {
        stamped += 1;
      } else {
        refused += 1;
      }
    });
    const state = this.revisionState();
    // A realm removed while its number was being taken has no container
    // left: nothing to record, and nothing refused.
    if (!directory.policyRepository()) {
      log.debug('XacmlStore.stampRevision(): no ou=policies to record ' +
                'revision ' + revision + ' on; the realm is gone.');
    } else if (!directory.stampPolicyRepository({
      xacmlRepositoryRevision: String(revision),
      xacmlRepositoryDigest: state.fingerprint })) {
      refused += 1;
    }
    if (refused) {
      log.warn(errorCodes.tag('STS-XACML-0350') + 'xacml: the directory ' +
               'refused ' + refused + ' revision stamp(s) for revision ' +
               revision + '; the next reconcile numbers them again.');
    }
    log.debug('Leaving XacmlStore.stampRevision(). ' + stamped +
              ' polic(ies) at revision ' + revision + '.');
    return refused;
  }

  // Called by `ldap/ldap_server.js` immediately after it creates ou=policies,
  // which is the only moment "the repository is new" is knowable. It writes
  // through the ordinary `write()` path — so the seeded document is parsed and
  // STATICALLY VALIDATED like any other, and a seed that stopped typechecking
  // would be refused at startup and say so rather than becoming the one policy
  // in the repository nobody had checked.
  /**
   * Writes the seeded policy as the repository's enabled root, through the
   * ordinary `write()`; called when `ou=policies` is first created.
   * @returns true when it was written
   */
  seed(): boolean {
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlStore.seed().');
    seeding = true;
    let written: WriteResult;
    try {
      written = this.write(SEED_NAME, SEED_DOCUMENT,
                           { isRoot: true, enabled: true,
                             description: 'Seeded role-based policy. ' +
                                          'Replace it rather than ' +
                                          'editing it.' });
    } finally {
      seeding = false;
    }
    if (!written.ok) {
      log.warn(errorCodes.tag('STS-XACML-0059') +
               'xacml: the seeded policy was refused: ' + written.why);
    }
    log.debug('Leaving XacmlStore.seed(). ' +
              (written.ok ? 'Seeded.' : 'Refused.'));
    return written.ok;
  }
}

// THE REVISION CLAIM'S AND COUNTER'S SCOPE (#2352), the one
// `persistence/tiers.js` keeps in the global tier; and how long a claim to
// number one change holds before another process may take it over.
const REVISION_SCOPE = 'xacml.policy-revision';
const REVISION_CLAIM_MS = XacmlProperties.REVISION_CLAIM_MS;

// How long a process that lost the claim to number a change waits for the
// holder's stamp, and how often it looks (#2352): a claim's lifetime and a
// little more, so a holder that died is taken over before it gives up.
const REVISION_WAIT_MS = REVISION_CLAIM_MS + 5000;
const REVISION_POLL_MS = XacmlProperties.REVISION_POLL_MS;

// Set while `seed()` writes (#2352): the seed starts no reconcile.
let seeding = false;

// HOW LONG AN ANSWER WAITS FOR THE REVISIONS (#2376): three seconds. A
// claim holder's stamp reaches another process in one change-log pull — a
// NOTIFY on PostgreSQL (tens of milliseconds), a poll every second on MariaDB
// — so three seconds covers the slowest ordinary arrival with margin, and is
// well inside a PEP's own pull timeout and its fifteen-second interval. Past
// it the pull is 503 with Retry-After and the flight finishes in the
// background, rather than holding the request for a dead holder's thirty.
const REQUEST_WAIT_MS = XacmlProperties.REQUEST_WAIT_MS;

// HOW LONG THE COUNTER'S HIGH-WATER MARK IS WAITED FOR (#2376): one
// second. `highest()` is a no-op upsert and a read of one row by its primary
// key — milliseconds on a store that answers. The store's own bounds (a
// connection, a pool slot: five seconds each) are longer than an answer's
// three, so a HANGING store would otherwise spend the whole answer and turn
// a pull that could have served the record into a 503. One second leaves two
// of the three for the rest of the flight.
const HIGHEST_TIMEOUT_MS = XacmlProperties.HIGHEST_TIMEOUT_MS;

// After the mark could not be read, how long the record is served without
// asking again (#2376): five seconds. An outage then costs one attempt per
// realm per five seconds, not one per poll, and a recovered store is asked
// within a third of a PEP's fifteen-second interval.
const OUTAGE_RETRY_MS = XacmlProperties.OUTAGE_RETRY_MS;
const outageUntil: Map<string, number> = new Map();

// How many rounds one flight runs while something it did not number is
// still pending (a write made during it); the next read starts another.
const FLIGHT_ROUNDS = XacmlProperties.FLIGHT_ROUNDS;

// The ONE reconcile flight of a realm in this process (#2352, #2376): every
// caller during it shares it.
const reconciling: Map<string, Promise<any>> = new Map();

// THE STATE, CACHED PER REALM on the directory's clock and the counter's
// high-water mark (#2352): a poll that changes nothing digests nothing.
const stateCache: Map<string, { key: string; mark: number;
                                state: RevisionState }> = new Map();

// The highest number the realm's counter is known to have handed out, and
// the clock key it was last read at (#2352). Per process: a mark only rises,
// and one read per move of the clock keeps it current.
const highWater: Map<string, number> = new Map();
const checkedAt: Map<string, string> = new Map();

function noteHighWater(realmId: string, value: number): void {
  helpers.log.debug('Entering noteHighWater().');
  if (value > (highWater.get(realmId) || 0)) {
    highWater.set(realmId, value);
  }
  helpers.log.debug('Leaving noteHighWater().');
}

// A `seed()` asked for before any instance existed — see the header.
let seedRequested = false;

/**
 * Seeds the repository through the installed instance, or holds the
 * request until an instance is installed.
 * @returns true when seeded or held, false when the seed was refused
 */
function seedFacade(): boolean {
  helpers.log.debug('Entering seedFacade().');
  if (slot.origin() === 'none') {
    seedRequested = true;
    helpers.log.debug('Leaving seedFacade(). Held until an instance is ' +
                      'installed.');
    return true;
  }
  const seeded = slot.get().seed();
  helpers.log.debug('Leaving seedFacade().');
  return seeded;
}

function wireStore(instance: XacmlStore): void {
  helpers.log.debug('Entering wireStore().');
  if (seedRequested) {
    seedRequested = false;
    instance.seed();
  }
  helpers.log.debug('Leaving wireStore().');
}

const slot = new InstanceSlot<XacmlStore>(
  'xacml/xacml_store',
  () => new XacmlStore(XacmlStore.defaultDeps()),
  wireStore, helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The XACML policy repository: `ou=policies` in the realm's directory.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  XacmlStore: XacmlStore,
  installInstance: (instance: XacmlStore): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  SCHEMA: XacmlStore.SCHEMA,
  // #543 phase 2b: the routes whose answers carry this module's prose, and
  // the prose by key.
  PROSE_ROUTES: XacmlStore.PROSE_ROUTES,
  prose: XacmlStore.prose,
  SEED_NAME: XacmlStore.SEED_NAME,
  SEED_DOCUMENT: XacmlStore.SEED_DOCUMENT,
  seed: seedFacade,
  setDirectory: XacmlStore.setDirectory,
  directoryInstalled: slot.forward('directoryInstalled'),
  setChangeObserver: slot.forward('setChangeObserver'),
  all: slot.forward('all'),
  read: slot.forward('read'),
  fgaPolicies: slot.forward('fgaPolicies'),
  fgaPolicyFor: slot.forward('fgaPolicyFor'),
  owned: XacmlStore.owned,
  root: slot.forward('root'),
  // #2352: the revisions.
  revision: slot.forward('revision'),
  revisionState: slot.forward('revisionState'),
  settleRevisions: slot.forward('settleRevisions'),
  settle: slot.forward('settle'),
  settleForAnswer: slot.forward('settleForAnswer'),
  contentDigestOf: slot.forward('contentDigestOf'),
  repository: slot.forward('repository'),
  write: slot.forward('write'),
  remove: slot.forward('remove'),
  standingChange: slot.forward('standingChange'),
  describe: slot.forward('describe'),
  parseDocument: slot.forward('parseDocument')
};
