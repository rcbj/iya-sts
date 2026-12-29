// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: group_claims.ts
//
// ---------------------------------------------------------------------------
// THE DIRECTORY'S GROUPS, IN A TOKEN.
//
// For anybody who is a member of a group in the embedded LDAP directory, every
// OAuth 2.0 access token, OIDC ID Token, UserInfo response, SAML 2.0 assertion
// and SAML 1.1 assertion this service issues carries a claim naming those
// groups — all five claim sets in `admin_stats.js`. It is
// automatic — there is nothing to tick per user and nothing to tick per set —
// and `groups.claim` turns the whole of it off.
//
// ---------------------------------------------------------------------------
// WHAT THIS DOES NOT CHANGE, AND THE SENTENCE IT DOES CHANGE.
//
// THE CLAIM GRANTS NOTHING. No endpoint in this service reads this claim and
// nothing decides anything on it. /admin/groups says so and goes on saying so.
//
// A GROUP ITSELF CAN GRANT SOMETHING NOW, AND NONE OF IT GOES THROUGH HERE.
// This paragraph used to say a group granted nothing at all, bar two. By now:
// `admin.readGroup`, `admin.writeGroup` and `admin.securityGroup`
// (`cn=admin-read`, `cn=admin-write`, `cn=security-admin`) decide who may use
// the ADMIN CONSOLE (`admin-ui/admin_rbac.ts`);
// `roles.remotePepGroup` and `roles.xacmlUserGroup` grant the built-in
// REMOTE_PEPS and XACML_USER roles; and a group may be a member of a
// configured role in `ou=roles` (`common/roles.js`). Every one of those reads
// the DIRECTORY at decision time, never this claim: the groups are put in the
// claim exactly like any other group a person is in. A client that saw
// `admin-write` in an access token and concluded the token could do something
// would be making precisely the mistake the paragraph above is about.
//
// What stopped being true is the OTHER half of that sentence, which used to run
// "...and no token carries a group from this directory". One now can. The two
// are different claims and merging them is the mistake to avoid — it is the
// same distinction this service already draws between an identity being
// RECORDED and an identity being AUTHENTICATED (a verified TLS client
// certificate, a presentation that verifies at the OID4VP Verifier). Carrying
// a fact is not acting on it.
//
// Why it is worth carrying at all: a groups claim is one of the two or three
// things a relying party actually branches on, and until now there was no way
// to produce one here. A client whose authorization code has never seen a
// `groups` member, or has only ever seen names where the next identity provider
// will send DNs, has never run that code. That is the whole value of this
// service, and `groups.claimValue` exists so both shapes are reachable.
//
// ---------------------------------------------------------------------------
// SIX THINGS ARE LOAD-BEARING.
//
// **It is a LIBRARY (rule 3) and it registers no route**, so its position in
// the require order is not a position at all. It requires `helpers.js`,
// `config.js`, `applications.js`, `admin_stats.js` and `error_codes.js`, and
// none of those requires it back — which
// is what keeps it out of the cycles rule 2 exists for. In particular
// `admin_stats.js` CANNOT require it: this file requires that one (for the
// set ids, the reserved names and `personKeyOf()`), so a require in the other
// direction would close a loop and node would hand back a half-initialised
// module whose exports are undefined. The symptom would arrive later and
// somewhere else as something that is not a function.
//
// **So the merge into a token is INVERTED, exactly as `claim_attributes.ts`'s
// is.** `admin_stats.js` offers `setGroupResolver()` and this file fills it at
// ITS require time. That is what buys the thing that matters: NO ISSUANCE SITE
// CHANGED. `oauth2.js`'s calls to `stats.jwtClaims()` and the two assertion
// builders' calls to `stats.samlAttributes()` are the lines they always were,
// and the groups claim arrives through them. Four edited call sites would have
// been four that drift and a fifth added later that nobody remembers — the same
// reasoning that keeps `signJwt()` the single token counter.
//
// **AND THE DIRECTORY ARRIVES THROUGH A SECOND SLOT, pointing the other way.**
// The membership can only be answered by `ldap_server.js`, which
// `common/protocol_stack.ts` requires at 21 (rule 6): requiring it from here
// would drag every `/ldap` route to the front of the express router that
// `/admin/sts-metadata` is built by walking. So this file offers
// `setDirectory()` and that one fills it, the same shape `vc_claims.js` and
// `applications.js` already have.
//
// **THE CLAIM IS OMITTED ENTIRELY FOR SOMEBODY IN NO GROUP.** Not an empty
// array — absent. That is what makes `groups.claim` defensible as ON by
// default: on a fresh start the only people in a group are the ones the
// directory seeds, so a caller who has never touched `ou=groups` gets the
// tokens it got before this file existed. An empty array would be a new member
// in every token every existing client parses, which is the upgrade this
// repository's claim-attribute selection defaults to nothing to avoid.
//
// **THE MEMBERSHIP IS READ PER TOKEN, never cached.** That is the same rule
// `applications.js` follows for the registry and for the same reason: it is
// what makes an `ldapadd` of a member change the very next token, which is the
// thing somebody came here to watch. There is nothing to gain by a cache on a
// mock whose store is a Map in this process.
//
// **A RESERVED NAME IS REFUSED AT ISSUANCE, NOT AT CONFIGURATION TIME.**
// `config.js` requires nothing from this repository — that is deliberate and
// `helpers.js` requires IT — so the reserved list cannot be reached from a
// `check` over there without copying it, and a copied list is one that goes
// wrong. So the refusal is here, it logs, and the token goes out without the
// claim rather than with an `exp` a web form could set. Same rule
// `setClaimSet()` applies to a typed claim, made in the only place that can
// make it.
// ---------------------------------------------------------------------------
// THE CAP, AND WHAT A RELYING PARTY SEES PAST IT (#2247, ASVS 5.0.0 4.2.5).
//
// An access token travels in an `Authorization` header and an ID Token in a
// redirect, a form and an `id_token_hint`; somebody in a few hundred groups
// used to get a token over Node.js's 16 KiB header bound (and the 8 KiB most
// other servers keep), and every API they called answered 431 with nothing
// pointing back here. `groups.claimMaxBytes` (4096 by default, 0 for no
// cap) bounds the claim in those two JWTs: the JSON of its values, measured
// before base64url. 4 KiB is about 150 group names of the usual length, or
// 60 DNs, and is the claim's share of an 8 KiB header once the rest of a
// token and an RS256 or ES256 signature are counted, so the tokens people
// realistically get today are unchanged.
//
// PAST THE CAP THE CLAIM IS A DISTRIBUTED CLAIM, OpenID Connect Core section
// 5.6.2, never a shorter list: a relying party that read a cut list would
// silently see somebody in fewer groups than they are in, and branch on it.
// The claim's name goes in `_claim_names` and points at the source
// `GROUPS_SOURCE`, whose `endpoint` is this realm's `/oauth2/groups`, which
// answers the whole list for the presented access token's subject as a
// signed JWT (section 5.6.2: "The endpoint URL MUST return the Claims as a
// JWT") — to a token that itself carries the reference, and as that token
// would have carried it below the cap (`groups_uncapped`, set only there). No `access_token` member is sent: the section lets the relying party
// present the access token it already holds, and putting one inside a token
// would make the token bigger, which is the opposite of the point. In an
// access token the same members tell a resource server where the list is.
//
// ONLY THE TWO JWTS. UserInfo is a response body and carries the whole list
// whatever its size; so does a SAML assertion, which travels in a POST body
// or a SOAP body (the HTTP-POST binding, WS-Trust, WS-Federation) and never
// in a header, and for which SAML 2.0 defines no reference to attributes
// held elsewhere — an attribute query would be a protocol of its own, and a
// cut attribute is the defect this file's multi-valued attribute rule
// exists to prevent. A Kerberos PAC carries no groups claim. And a context
// that names no base URL (the console's preview, a WS-Trust JWT) is left
// whole, because there is no endpoint to point at.
//
// The cut is applied by `overage()` AFTER every layer and the release filter
// have run (`admin_stats.js`'s `jwtClaims()`), and only to the value THIS
// layer produced: a typed claim or a directory attribute of the same name won
// over it and is somebody's statement, not this one's.
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GroupClaims` takes the logger, the settings, the application
// registry, the claim-set registry (`admin_stats.js`) and the error codes
// through its constructor, and holds the directory slot. The module still
// exports every old name — `setDirectory` among them, the slot
// `ldap/ldap_server.js` fills. Since #50's R2 the composition root builds the
// instance (`GroupClaims.defaultDeps()`) and installs it; the module's old
// export names are FACADES that forward to it, for the JavaScript callers, and
// a process without the root builds a default when this module finishes
// loading. Its `wire()` FILLS `stats.setGroupResolver()` and then writes the
// load line, in the original order, and nothing calls this module's exports
// during the fill.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
// The claim sets, the reserved names, the SAML 1.1 default namespace and
// the identity normalisation. This is the module whose slot is filled at the
// bottom of this file, and the dependency runs in this direction only.
// A LIBRARY REQUIRING A LIBRARY (rule 3e's test): applications.js registers no
// route and requires nothing that requires this, so it closes no cycle and
// moves nothing in the router. It is here for the four per-application
// overrides the functions below resolve.
import applications = require('./applications');
import stats = require('./admin_stats');
// The registry of failure codes, a LEAF — see common/error_codes.js.
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');

const { log } = helpers;

// The claim sets the cap applies to (#2247): the two JWTs that travel in a
// header or a URL. See THE CAP above.
const OVERAGE_SETS = ['access_token', 'id_token'];

// The `_claim_sources` member a groups claim past the cap points at.
const GROUPS_SOURCE = 'sts-groups';

// One group as `ldap_server.js`'s groupsOfUser() reports it.
interface GroupRow {
  dn?: string;
  cn?: string;
  via: string[];
  [member: string]: unknown;
}

// What `ldap_server.js` installs through `setDirectory()`.
interface DirectoryHooks {
  groupsOfUser?(key: string): { dn: string; entryFound?: boolean;
                                groups: GroupRow[] } | null;
}

// The two kinds of context the resolver halves are handed.
interface IssuanceContext {
  application?: unknown;
  // The realm's base URL the token is issued under (#2247): where the
  // distributed claim's endpoint is, past the cap.
  base_url?: unknown;
  // Set only by `/oauth2/groups` (#2247), which answers what the token would
  // have carried below the cap: the layers and release filter run, and the
  // cap does not.
  groups_uncapped?: unknown;
  username?: unknown;
  subject?: unknown;
  client_id?: unknown;
  audience?: unknown;
  [member: string]: unknown;
}

// What this module needs from the rest of the service. Named for what is
// asked of each, so a test can supply exactly that and nothing more.
interface GroupClaimsDeps {
  log: typeof helpers.log;
  config: { value(key: string): unknown };
  applications: {
    settingFor(identifier: string, settingKey: string, config: any): any;
    clientIdentifierOf(clientId: unknown): string;
  };
  stats: {
    personKeyOf(value: unknown): string;
    RESERVED_JWT_CLAIMS: string[];
    DEFAULT_SAML11_NAMESPACE: string;
    CLAIM_SET_IDS: string[];
    setGroupResolver(hooks: unknown): void;
  };
  errorCodes: {
    mark<T>(target: T, code: string): T;
    tag(code: string): string;
  };
}

/**
 * Puts the directory's groups in every token and assertion this service issues,
 * as one claim naming the groups a person is a member of.
 *
 * Per application, with the service-wide `groups.*` settings as the default. A
 * group here grants nothing; the claim is only carried.
 */
class GroupClaims {
  // -------------------------------------------------------------------------
  // THE DIRECTORY SLOT. See the header for why the direction is this way
  // round.
  //
  // One function: groupsOfUser(key), which answers "which groups is this
  // person in" for one identity key. What counts as a group, how a member
  // value is resolved, and where the containers are stay over there — this
  // module decides what to DO with the answer and nothing about what the
  // answer is.
  // -------------------------------------------------------------------------
  private directory: DirectoryHooks | null = null;

  // Whether the retired `groups.claimFromMemberOf` has been reported on
  // (STS-REG-0381): once per process, not once per token.
  private retiredNoted = false;

  /**
   * Creates the groups claim.
   *
   * @param deps - its dependencies: the logger, config, the application
   * register, `admin_stats` and the error-code table
   */
  constructor(private readonly deps: GroupClaimsDeps) {
    deps.log.debug("Entering GroupClaims.constructor().");
    deps.log.debug("Leaving GroupClaims.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): GroupClaimsDeps {
    log.debug("Entering GroupClaims.defaultDeps().");
    log.debug("Leaving GroupClaims.defaultDeps().");
    return {
      log: log,
      config: config,
      applications: applications,
      stats: stats,
      errorCodes: errorCodes
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2).
  /**
   * Installs an instance's resolver into `admin_stats`, the work loading this
   * module did before R2.
   *
   * @param instance - the instance installed
   */
  static wire(instance: GroupClaims): void {
    log.debug("Entering GroupClaims.wire().");
    instance.installResolver();
    log.info('The group claim is loaded: an access token, an ID Token and ' +
             'both SAML assertions will carry "' + instance.claimName() +
             '" for anybody who is a member of a group in the embedded ' +
             'directory. It is ' + (instance.enabled() ? 'ON' : 'OFF') +
             ' (groups.claim), and the claim is omitted entirely for ' +
             'somebody who is in no group. A group here still grants ' +
             'nothing — no endpoint reads this claim.');
    log.debug("Leaving GroupClaims.wire().");
  }

  // -------------------------------------------------------------------------
  // The settings, read PER TOKEN rather than captured here.
  //
  // All four are `runtime: true` in config.js's table, and a module-level
  // `const` is the one thing /admin/config cannot reach — it would fail in the
  // direction that looks like the console is broken. So they are functions,
  // the same way `maxEntries()` and `clockSkewSeconds()` are.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // ALL FOUR ARE PER APPLICATION SINCE 2026-08-27, AND THESE FOUR FUNCTIONS
  // ARE THE ONLY PLACE THAT IS DECIDED.
  //
  // Each takes the application a token or an assertion is being issued TO and
  // answers what that application should get: `appGroupsClaim` and its three
  // siblings on the entry where they are set, and the service-wide setting
  // where they are not.
  //
  // THIS IS THE ONE OVERRIDE GROUP THAT IS NOT A PROTOCOL'S, and that is the
  // point of it: all four claim sets come through here, so one application
  // entry answers for that application's access token, its ID Token, its SAML
  // 2.0 assertion and its SAML 1.1 one at once. An application declared for
  // two protocols gets the same claim name in both, which is what a claim
  // mapping should do and is why these are four attributes rather than eight.
  //
  // AN EMPTY `app` GETS THE SERVICE-WIDE VALUE, which is what every caller got
  // before this existed — and is deliberately what the console's preview gets,
  // because a preview with no application in mind is asking what the DEFAULT
  // does. groupsOf() says so in its answer.
  /**
   * Tells whether the groups claim is on for an application (`groups.claim`).
   *
   * @param app - the application a token is issued to; empty for the
   * service-wide value
   * @returns true when the claim is carried
   */
  enabled(app?: unknown): boolean {
    const { log, applications, config } = this.deps;
    log.debug("Entering GroupClaims.enabled().");
    log.debug("Leaving GroupClaims.enabled().");
    return !!applications.settingFor((app || '') as string, 'groups.claim',
                                     config);
  }

  /**
   * Returns the claim's name for an application (`groups.claimName`).
   *
   * @param app - the application; empty for the service-wide value
   * @returns the claim name
   */
  claimName(app?: unknown): string {
    const { log, applications, config } = this.deps;
    log.debug("Entering GroupClaims.claimName().");
    log.debug("Leaving GroupClaims.claimName().");
    return String(applications.settingFor((app || '') as string,
                                          'groups.claimName',
                                          config) || '').trim();
  }

  /**
   * Returns how each group is spelled in the claim for an application
   * (`groups.claimValue`), `cn` by default.
   *
   * @param app - the application; empty for the service-wide value
   * @returns the value form
   */
  valueForm(app?: unknown): string {
    const { log, applications, config } = this.deps;
    log.debug("Entering GroupClaims.valueForm().");
    log.debug("Leaving GroupClaims.valueForm().");
    return String(applications.settingFor((app || '') as string,
                                          'groups.claimValue',
                                          config) || 'cn').trim();
  }

  /**
   * Notes, once per process, that the retired `groups.claimFromMemberOf`
   * (or an application's `appGroupsClaimFromMemberOf`) is on: it changes
   * nothing since #1622 (rcbj's decision of 2026-12-19), because a person's
   * own `memberOf` is never believed. The row stays, so a configuration that
   * names it keeps starting, as `xacml.pepNotifyAllowHttp`'s did.
   *
   * @param app - the application; empty for the service-wide value
   */
  noteRetiredMemberOf(app?: unknown): void {
    const { log, applications, config, errorCodes } = this.deps;
    log.debug("Entering GroupClaims.noteRetiredMemberOf().");
    if (this.retiredNoted) {
      log.debug("Leaving GroupClaims.noteRetiredMemberOf(). Said already.");
      return;
    }
    if (!applications.settingFor((app || '') as string,
                                 'groups.claimFromMemberOf', config)) {
      log.debug("Leaving GroupClaims.noteRetiredMemberOf(). Off.");
      return;
    }
    this.retiredNoted = true;
    log.warn(errorCodes.tag('STS-REG-0381') + 'groups.claimFromMemberOf ' +
             '(or appGroupsClaimFromMemberOf) is on and is ignored: it was ' +
             'retired with #1622, and a groups claim carries only the ' +
             'groups that list a person. Remove the setting.');
    log.debug("Leaving GroupClaims.noteRetiredMemberOf(). Said.");
  }

  // WHICH APPLICATION A CLAIM IS BEING BUILT FOR, out of the context both
  // resolver halves are handed. `client_id` is what an OAuth 2.0 or OIDC
  // context carries and `audience` is what a SAML one does — the service
  // provider's entityID, or the SAML 1.1 relying party — and the registry
  // files an application under either, so one lookup answers for all four
  // claim sets.
  /**
   * Returns the most bytes the claim's values may take in an access token or
   * ID Token (`groups.claimMaxBytes`), measured as their JSON; 0 is no cap.
   *
   * @returns the budget in bytes
   */
  maxBytes(): number {
    const { log, config } = this.deps;
    log.debug("Entering GroupClaims.maxBytes().");
    // Read directly: 0 is a legal value (no cap), and `|| n` would hide it.
    const raw = Number(config.value('groups.claimMaxBytes'));
    log.debug("Leaving GroupClaims.maxBytes().");
    return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0;
  }

  /**
   * Replaces a groups claim over `groups.claimMaxBytes` in an access token or
   * ID Token with an OpenID Connect Core section 5.6.2 distributed claim
   * naming this realm's `/oauth2/groups` (#2247). Below the cap, in any other
   * claim set, or with no base URL in the context, nothing changes.
   *
   * @param setId - the claim set
   * @param context - the issuance context; `base_url` names the endpoint
   * @param claims - the merged claims, changed in place
   * @param produced - what this layer produced for the token, so that only
   *   its own value is ever cut
   * @returns true when the claim was replaced
   */
  overage(setId: unknown, context: IssuanceContext | null | undefined,
          claims: Record<string, unknown> | null | undefined,
          produced: Record<string, unknown> | null | undefined): boolean {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.overage(). set=" + setId);
    if (OVERAGE_SETS.indexOf(String(setId)) < 0 || !claims || !produced ||
        (context && context.groups_uncapped === true)) {
      log.debug("Leaving GroupClaims.overage(). Not a capped set.");
      return false;
    }
    const name = Object.keys(produced)[0];
    const values = name ? claims[name] : undefined;
    if (!name || !Array.isArray(values) || values !== produced[name]) {
      log.debug("Leaving GroupClaims.overage(). No groups claim of this " +
                "layer's.");
      return false;
    }
    const budget = this.maxBytes();
    const size = Buffer.byteLength(JSON.stringify(values));
    const base = String((context && context.base_url) || '')
      .replace(/\/+$/, '');
    if (!budget || size <= budget || !base) {
      log.debug("Leaving GroupClaims.overage(). " + size + " byte(s), " +
                "budget " + (budget || 'none') + ".");
      return false;
    }
    delete claims[name];
    const names = (claims._claim_names && typeof claims._claim_names ===
                   'object') ? claims._claim_names as Record<string, string>
      : {};
    const sources = (claims._claim_sources && typeof claims._claim_sources ===
                     'object')
      ? claims._claim_sources as Record<string, unknown> : {};
    names[name] = GROUPS_SOURCE;
    sources[GROUPS_SOURCE] = { endpoint: base + '/oauth2/groups' };
    claims._claim_names = names;
    claims._claim_sources = sources;
    log.debug("Leaving GroupClaims.overage(). " + values.length +
              " group(s), " + size + " bytes over " + budget + ": " +
              "referenced as a distributed claim.");
    return true;
  }

  private appOf(context: IssuanceContext | null | undefined): string {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.appOf().");
    const ctx = context || {};
    log.debug("Leaving GroupClaims.appOf().");
    // `application` first (#483): a caller that resolved the application
    // names it — WS-Trust, whose audience is an AppliesTo URI that
    // `applications.settingFor()` (an identifier lookup) cannot reach.
    // A client_id by the entry that answers for it (#3426).
    return String(ctx.application ||
      (ctx.client_id
        ? this.deps.applications.clientIdentifierOf(ctx.client_id) : '') ||
      ctx.audience || '');
  }

  /**
   * Fills the directory slot the groups are read through; `ldap/ldap_server.js`
   * fills it.
   *
   * @param hooks - the directory's `groupsOfUser()` hook, or null to empty the
   * slot
   */
  setDirectory(hooks: DirectoryHooks | null | undefined): void {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.setDirectory().");
    this.directory = hooks || null;
    log.debug("A directory was installed; the groups claim can now be read " +
              "from the embedded LDAP directory.");
    log.debug("Leaving GroupClaims.setDirectory().");
  }

  private directoryLoaded(): boolean {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.directoryLoaded().");
    log.debug("Leaving GroupClaims.directoryLoaded().");
    return !!(this.directory &&
              typeof this.directory.groupsOfUser === 'function');
  }

  // Wrapped, for the reason every other directory read in this service is
  // wrapped: a store this service consults must never be able to fail the
  // issuance it was consulted during. A token missing its groups claim is a
  // bug somebody can see and diagnose; a token endpoint returning 500 because
  // an entry was mid-write is a bug that looks like the token endpoint.
  //
  // This comment used to say readGroups(), nameProblem() and valuesFrom()
  // carry no Entering/Leaving pair because groupsOf() already brackets them.
  // The 2026-09-12 style sweep gave all three a pair, so the log now shows
  // them.
  private readGroups(username: string) {
    const { log, stats, errorCodes } = this.deps;
    log.debug("Entering GroupClaims.readGroups().");
    if (!this.directoryLoaded()) {
      log.debug("Leaving GroupClaims.readGroups().");
      return null;
    }
    try {
      // Normalised for the reason vc_claims.js's directoryAttributes() gives:
      // the directory files a person under their name, so an access token's
      // `urn:uuid:<entryUUID>` would otherwise look up an entry nothing ever
      // created. personKeyOf() answers with the entry that holds the WHOLE
      // name, or the name itself (#3215).
      log.debug("Leaving GroupClaims.readGroups().");
      return this.directory.groupsOfUser(stats.personKeyOf(username)) ||
        null;
    } catch (e) {
      log.error(errorCodes.tag('STS-REG-0045') +
                'the directory threw while being read for the groups claim ' +
                'and was ignored; the token is issued without it: ' +
                e.message);
      log.debug("Leaving GroupClaims.readGroups().");
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // Is the configured name usable?
  //
  // Returned as a reason string rather than a boolean, because both the
  // console and the management API have to be able to SAY why a claim that is
  // switched on is not arriving. "It is configured and nothing appears in my
  // token" is the single most expensive way for this to fail, and an empty
  // reason is what turns it into a support question.
  // -------------------------------------------------------------------------
  private nameProblem(app?: unknown): string {
    const { log, stats } = this.deps;
    log.debug("Entering GroupClaims.nameProblem().");
    const name = this.claimName(app);
    if (!name) {
      log.debug("Leaving GroupClaims.nameProblem().");
      return 'groups.claimName is empty, so there is no claim to add.';
    }
    if (stats.RESERVED_JWT_CLAIMS.indexOf(name) >= 0) {
      log.debug("Leaving GroupClaims.nameProblem().");
      return '"' + name + '" is one of the names this service sets itself (' +
             stats.RESERVED_JWT_CLAIMS.join(', ') + '), so it is refused for ' +
             'the same reason a typed custom claim of that name is: a ' +
             'settable `exp` or `scope` would produce tokens that fail to ' +
             'verify, or change what UserInfo answers, with nothing pointing ' +
             'back at the setting. Choose another groups.claimName.';
    }
    log.debug("Leaving GroupClaims.nameProblem().");
    return '';
  }

  // -------------------------------------------------------------------------
  // THE VALUES.
  //
  // Every row `groupsOfUser()` answers counts: since #1622 it answers only
  // the groups that LIST the person (or, for a projection, the groups its
  // home cell listed them in), because their own `memberOf` is never
  // believed (rcbj's decision of 2026-12-19). `groups.claimFromMemberOf`,
  // which chose whether such a value counted, is retired and ignored.
  //
  // Deduplicated on the VALUE and not on the DN, because two entries can share
  // a `cn` — a `groupOfNames` somebody added under `ou=users` and a real one
  // under `ou=groups` — and a claim listing `developers` twice is a claim every
  // client has to defend against for no reason. First occurrence wins, and the
  // order is the directory's own (DN order), so the same directory produces
  // the same claim every time rather than one that reshuffles between tokens.
  // -------------------------------------------------------------------------
  private valuesFrom(rows: GroupRow[] | null | undefined,
                     form: string): string[] {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.valuesFrom().");
    const seen = new Set<string>();
    const out: string[] = [];
    (rows || []).forEach(function (row) {
      const value = form === 'dn' ? String(row.dn || '') :
        String(row.cn || '');
      if (!value || seen.has(value)) {
        return;
      }
      seen.add(value);
      out.push(value);
    });
    log.debug("Leaving GroupClaims.valuesFrom().");
    return out;
  }

  // Everything about one person's groups claim, in one object, so that the
  // issuance path, the console's preview and the management API's reply are
  // three readers of one answer rather than three walks that can disagree.
  // That is the same reason claim_attributes.ts's previewFor() is built on the
  // function the issuance path calls.
  /**
   * Answers everything about one person's groups claim for one application: the
   * issuance path, the console's preview and the management API read this one
   * answer.
   *
   * An unusable claim name (STS-REG-0046) or an unreadable directory
   * (STS-REG-0045) is marked on the answer, and the token is issued without the
   * claim.
   *
   * @param username - the person
   * @param app - the application; empty for the service-wide defaults
   * @returns the settings in force, the person's DN, groups and claim `values`,
   * and a `reason` when there are none
   */
  groupsOf(username: unknown, app?: unknown) {
    const { log, stats, errorCodes } = this.deps;
    log.debug("Entering GroupClaims.groupsOf(). user=" + username +
              ", app=" + (app || '(the service-wide defaults)'));
    const out = {
      user: String(username == null ? '' : username),
      key: stats.personKeyOf(username),
      // WHICH APPLICATION THIS ANSWER IS FOR, reported rather than left
      // implicit: the same person can get two different claim names in two
      // applications, and an answer that did not say which one it was about
      // would be unusable for explaining either.
      application: String(app || ''),
      enabled: this.enabled(app),
      loaded: this.directoryLoaded(),
      claim: this.claimName(app),
      valueForm: this.valueForm(app),
      reason: '',
      dn: '',
      entryFound: false,
      groups: [] as GroupRow[],
      values: [] as string[]
    };
    if (!out.enabled) {
      out.reason = 'groups.claim is off, so no token or assertion carries a ' +
                   'groups claim.';
      log.debug("Leaving GroupClaims.groupsOf(). The feature is off.");
      return out;
    }
    out.reason = this.nameProblem(app);
    if (out.reason) {
      log.debug("Leaving GroupClaims.groupsOf(). The configured name is " +
                "unusable.");
      // A token is issued WITHOUT the claim somebody switched on. Carried
      // non-enumerably, so the report `/admin/groups` serialises is unchanged.
      return errorCodes.mark(out, 'STS-REG-0046');
    }
    if (!out.loaded) {
      out.reason = 'The embedded LDAP directory is not loaded in this ' +
                   'process, so there are no groups to read. Nothing else is ' +
                   'affected.';
      log.debug("Leaving GroupClaims.groupsOf(). There is no directory.");
      return out;
    }

    const read = this.readGroups(out.user);
    if (!read) {
      out.reason = 'The directory could not be read; the token is issued ' +
                   'without a groups claim.';
      log.debug("Leaving GroupClaims.groupsOf(). The directory read failed.");
      return errorCodes.mark(out, 'STS-REG-0045');
    }
    out.dn = read.dn;
    out.entryFound = !!read.entryFound;
    out.groups = read.groups;
    this.noteRetiredMemberOf(app);
    out.values = this.valuesFrom(read.groups, out.valueForm);
    if (!out.values.length) {
      // Not an error and phrased as one of the two ordinary answers, because
      // it is BY FAR the common one and a reader who sees "reason" filled in
      // assumes something is broken otherwise.
      out.reason = 'This person is in no group here, so the claim is ' +
                   'omitted entirely rather than sent as an empty list.';
    }
    log.debug("Leaving GroupClaims.groupsOf(). " + out.values.length +
              " group(s) for " + out.dn + ".");
    return out;
  }

  // Who the token is about. The two kinds of caller spell it differently and
  // neither spelling is wrong — oauth2.js's context calls it `username`
  // because that is the claim it carries, and the assertion builders call it
  // `subject` because that is what a SAML Subject is. Reading both here is one
  // line, and it is the same line claim_attributes.ts has for the same reason.
  private subjectOf(context: IssuanceContext | null | undefined): string {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.subjectOf().");
    const ctx = context || {};
    log.debug("Leaving GroupClaims.subjectOf().");
    return String(ctx.username || ctx.subject || '');
  }

  // -------------------------------------------------------------------------
  // What the two resolver halves hand back.
  //
  // Both are shaped so an EMPTY answer is the ordinary one — `{}` and `[]` —
  // and both go through groupsOf() rather than reading the directory
  // themselves, so the console's preview cannot come to disagree with the
  // token.
  //
  // `setId` is accepted and deliberately unread: all five sets carry the
  // claim, because "automatically" is what this feature is for and a per-set
  // selection is what the claim-set pages already offer for everything that
  // wants one. It stays in the signature because the resolver contract has it
  // and because a future per-set rule would go here rather than at five call
  // sites.
  // -------------------------------------------------------------------------
  /**
   * The resolver's JWT half: the groups claim for a token's context.
   *
   * @param setId - the claim set; accepted and unread, since every set carries
   * the claim
   * @param context - the issuance context: `username` or `subject`, and
   * `client_id` or `audience`
   * @returns `{ <claim>: [groups] }`, or `{}` when there are none
   */
  jwtClaimsFor(setId: unknown,
               context: IssuanceContext | null | undefined) {
    const { log } = this.deps;
    log.debug("Entering GroupClaims.jwtClaimsFor().");
    const answer = this.groupsOf(this.subjectOf(context),
                                 this.appOf(context));
    if (!answer.values.length) {
      log.debug("Leaving GroupClaims.jwtClaimsFor().");
      return {};
    }
    const out: Record<string, string[]> = {};
    out[answer.claim] = answer.values;
    log.debug("Leaving GroupClaims.jwtClaimsFor().");
    return out;
  }

  // A SAML Attribute is multi-valued in both profiles — several
  // <AttributeValue> children under one <Attribute> — and that is how this is
  // emitted, through the `values` member both builders now understand. The
  // alternative was one <Attribute> element per group with the same Name,
  // which is the exact defect samlAttributes()'s dedup filter exists to
  // prevent: a relying party reads the first and silently sees one group where
  // the person is in four.
  /**
   * The resolver's SAML half: the groups as one multi-valued attribute.
   *
   * @param setId - the claim set; `saml11` adds the default SAML 1.1 namespace
   * @param context - the issuance context
   * @returns a one-element attribute list, or `[]` when there are none
   */
  samlAttributesFor(setId: unknown,
                    context: IssuanceContext | null | undefined) {
    const { log, stats } = this.deps;
    log.debug("Entering GroupClaims.samlAttributesFor().");
    const answer = this.groupsOf(this.subjectOf(context),
                                 this.appOf(context));
    if (!answer.values.length) {
      log.debug("Leaving GroupClaims.samlAttributesFor().");
      return [];
    }
    const attribute: { name: string; value: string; values: string[];
                       namespace?: string } =
      { name: answer.claim, value: answer.values[0],
        values: answer.values.slice(0) };
    // The same default namespace a typed SAML 1.1 claim gets, for the reason
    // admin_stats.js states beside it: it is the claim namespace every
    // WS-Federation relying party already reads, so an attribute configured
    // with just a name arrives somewhere useful instead of somewhere nothing
    // looks.
    if (setId === 'saml11') {
      attribute.namespace = stats.DEFAULT_SAML11_NAMESPACE;
    }
    log.debug("Leaving GroupClaims.samlAttributesFor().");
    return [attribute];
  }

  // The feature's own state, for the console's section and for all three
  // claim-set pages' JSON replies (`admin-core/admin_views.ts`). Built here
  // rather than in admin.js because two surfaces answer it and neither of them
  // should be reading the four settings itself.
  /**
   * Reports the feature's state for the console and the claim-set pages' JSON
   * replies.
   *
   * @returns the service-wide settings, whether a directory is loaded, any
   * problem with the name, and what the claim does and does not grant
   */
  state() {
    const { log, stats } = this.deps;
    log.debug("Entering GroupClaims.state().");
    const out = {
      enabled: this.enabled(),
      loaded: this.directoryLoaded(),
      claim: this.claimName(),
      valueForm: this.valueForm(),
      sets: stats.CLAIM_SET_IDS.slice(0),
      problem: this.enabled() ? this.nameProblem() : '',
      // Said in the reply and not only on the page, because it is the
      // sentence a caller is most likely to get wrong about this feature, and
      // the API is read by people who never open the console.
      grants: 'A group here grants nothing. No endpoint in this service ' +
              'reads this claim and nothing decides anything on it; the ' +
              'token merely carries it. The admin-console roles are the one ' +
              'exception and are not an exception to THIS sentence: they ' +
              'are read from the directory by /admin and never from this ' +
              'claim, so a token carrying admin-write can still do nothing a ' +
              'token without it cannot.',
      precedence: 'A typed claim and a directory attribute of the same name ' +
                  'both win over the groups claim.',
      maxBytes: this.maxBytes(),
      settings: ['groups.claim', 'groups.claimName', 'groups.claimValue',
                 'groups.claimMaxBytes']
    };
    log.debug("Leaving GroupClaims.state(). enabled=" + out.enabled);
    return out;
  }

  // -------------------------------------------------------------------------
  // FILLING THE SLOT.
  //
  // This is the whole of the installation, and it is why no issuance site
  // changed. admin_stats.js calls these two from inside jwtClaims() and
  // samlAttributes(), wraps them, and merges what comes back UNDERNEATH both
  // the typed claims and the directory attributes — see the note on
  // precedence there.
  //
  // Done at require time, like every other inverted dependency here: since
  // #50's R2 `wire()` calls this when the root installs the instance (or,
  // without the root, when this module finishes loading). A process that never
  // loads this module simply has no groups claim, which is a smaller service
  // and not a broken one.
  // -------------------------------------------------------------------------
  /**
   * Fills `admin_stats.setGroupResolver()` with this instance's two resolver
   * halves.
   */
  installResolver(): void {
    const { log, stats } = this.deps;
    log.debug("Entering GroupClaims.installResolver().");
    stats.setGroupResolver({
      jwtClaims: this.jwtClaimsFor.bind(this),
      samlAttributes: this.samlAttributesFor.bind(this),
      // #2247: the cap, applied after every layer has run.
      overage: this.overage.bind(this)
    });
    log.debug("Leaving GroupClaims.installResolver().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GroupClaims>(
  'common/group_claims',
  () => new GroupClaims(GroupClaims.defaultDeps()),
  GroupClaims.wire,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The groups claim: the directory's groups in every access token, ID Token,
 * UserInfo response and SAML assertion this service issues.
 *
 * Exports the class and facades forwarding to the instance the composition root
 * built.
 *
 * @namespace
 */
export = {
  GroupClaims: GroupClaims,
  installInstance: (instance: GroupClaims): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  setDirectory: slot.forward('setDirectory'),
  enabled: slot.forward('enabled'),
  claimName: slot.forward('claimName'),
  maxBytes: slot.forward('maxBytes'),
  overage: slot.forward('overage'),
  GROUPS_SOURCE: GROUPS_SOURCE,
  valueForm: slot.forward('valueForm'),
  groupsOf: slot.forward('groupsOf'),
  jwtClaimsFor: slot.forward('jwtClaimsFor'),
  samlAttributesFor: slot.forward('samlAttributesFor'),
  state: slot.forward('state')
};
