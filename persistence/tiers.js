// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tiers.js
//
// ---------------------------------------------------------------------------
// WHICH TIER EVERY STORED THING BELONGS TO (#98, 2026-09-28).
//
// A service deployed as cells keeps its store in TWO databases per cell
// (`persistence/CLAUDE.md`, *Tiers*):
//
//   GLOBAL    configuration and control-plane state with no personal data —
//             realms, settings, applications, policies, keys, the routing
//             index — one writer for the whole service and a read replica in
//             every cell.
//   CELL      what is homed or minted here: the people homed in this cell's
//             jurisdiction (RESIDENT) and the sessions, codes and tokens this
//             cell minted (LOCAL). Never replicated outside the jurisdiction,
//             and sealed under the cell's own key.
//
// The design names three tiers and the store has two databases, because
// RESIDENT and LOCAL live in the same place and differ only in what may be
// done with them: a resident row may be PROJECTED to another cell for a
// session the policy lets it hold (#98 D9) and a local row never leaves.
//
// **THIS FILE IS THE ONE PLACE A STORE'S TIER IS DECIDED, AND EVERY STORE HAS
// TO BE IN IT.** A minted handle that is in neither list below is refused by
// `mintedTierOf()` as unclassified — and `tests/cell_tiers.js` reads every
// `persist:` in the tree and fails on one that is missing, so a new store
// cannot arrive without somebody deciding where it lives. The alternative, a
// default tier, would be a default ANSWER to a residency question, and the
// wrong default is a person's data in another country with nothing failing.
//
// **IN SINGLE-CELL MODE THE ANSWERS ARE STILL GIVEN AND IGNORED**: both tiers
// are the one database, and `persistence_tiered.js` is not built at all.
//
// A LEAF: no route, no require of this service's modules.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'sts-persistence-tiers' });

// ---------------------------------------------------------------------------
// THE DIRECTORY. An entry's tier is decided by where it sits and, for a
// device, by who owns it:
//
//   * a PERSON (an entry below `ou=users`) is RESIDENT — the whole point;
//   * a DEVICE (below `ou=devices`) is resident when a person owns it and
//     global when an application does, because an application is
//     configuration every cell has and so are its devices;
//   * a GROUP's DEFINITION is global and its MEMBERSHIP is split: the members
//     that are resident people stay in their cell, every other member (an
//     application, a group) is global. `splitGroup()` and `joinGroup()` are
//     the two halves; a cell holds each group with its own residents in it;
//   * everything else — applications, policies, roles, federations, the
//     realm's own containers — is GLOBAL.
// ---------------------------------------------------------------------------
const RESIDENT_CONTAINERS = ['ou=users'];
const DEVICE_CONTAINER = 'ou=devices';
const GROUP_CONTAINER = 'ou=groups';
// The membership attributes a group's members are split out of. `memberUid`
// (RFC 2307's posixGroup) holds LOGIN NAMES rather than DNs, so every value
// of it is a person's and goes to the cell half: a name is exactly what the
// global tier must never hold.
const MEMBER_ATTRIBUTES = ['member', 'uniquemember', 'memberuid'];
const NAME_MEMBER_ATTRIBUTES = ['memberuid'];

// The RDNs of a normalised DN key, lower-cased. A DN key is already
// normalised by the directory; this only splits it, and does not attempt an
// RFC 4514 parse because a key never carries an escaped comma in the RDNs
// this file looks at (the containers are fixed names).
function rdnsOf(dnKey) {
  log.debug("Entering rdnsOf().");
  const out = String(dnKey || '').toLowerCase().split(',')
    .map(function (one) {
      return one.trim();
    })
    .filter(function (one) {
      return one;
    });
  log.debug("Leaving rdnsOf().");
  return out;
}

// Where a DN sits relative to a container directly under the realm's base:
// 'inside' when it is below `container,<dc=…>`, 'container' when it IS the
// container, and '' otherwise. The base is every trailing `dc=` RDN.
function placeOf(dnKey, container) {
  log.debug("Entering placeOf().");
  const rdns = rdnsOf(dnKey);
  let base = rdns.length;
  while (base > 0 && rdns[base - 1].indexOf('dc=') === 0) {
    base -= 1;
  }
  const at = base - 1;
  if (at < 0 || rdns[at] !== container) {
    log.debug("Leaving placeOf(). Not under it.");
    return '';
  }
  log.debug("Leaving placeOf().");
  return at === 0 ? 'container' : 'inside';
}

// One attribute of an entry's attribute map, whatever its case — the store
// keeps the names as the directory wrote them.
function attributeOf(attrs, name) {
  log.debug("Entering attributeOf().");
  const wanted = String(name).toLowerCase();
  const key = Object.keys(attrs || {}).filter(function (one) {
    return one.toLowerCase() === wanted;
  })[0];
  const value = key === undefined ? [] : attrs[key];
  log.debug("Leaving attributeOf().");
  return Array.isArray(value) ? value : (value === undefined ? [] : [value]);
}

/**
 * Tells whether a DN names a person homed somewhere — an entry below
 * `ou=users`.
 *
 * @param dnKey - the normalised DN
 * @returns true for a person's entry
 */
function isPersonDn(dnKey) {
  log.debug("Entering isPersonDn().");
  const out = RESIDENT_CONTAINERS.some(function (container) {
    return placeOf(dnKey, container) === 'inside';
  });
  log.debug("Leaving isPersonDn(). " + out);
  return out;
}

/**
 * Tells whether a DN names a group — an entry below `ou=groups`.
 *
 * @param dnKey - the normalised DN
 * @returns true for a group
 */
function isGroupDn(dnKey) {
  log.debug("Entering isGroupDn().");
  const out = placeOf(dnKey, GROUP_CONTAINER) === 'inside';
  log.debug("Leaving isGroupDn(). " + out);
  return out;
}

/**
 * Decides which tier a directory entry is stored in.
 *
 * @param dnKey - the entry's normalised DN
 * @param attrs - its attributes (a device's owner kind decides its tier)
 * @returns 'cell' for a person or a person's device, 'split' for a group
 *   (definition global, resident members in the cell), 'global' otherwise
 */
function directoryTierOf(dnKey, attrs) {
  log.debug("Entering directoryTierOf().");
  if (isPersonDn(dnKey)) {
    log.debug("Leaving directoryTierOf(). A person.");
    return 'cell';
  }
  if (placeOf(dnKey, DEVICE_CONTAINER) === 'inside') {
    const kind = String(attributeOf(attrs, 'stsDeviceOwnerKind')[0] ||
                        'person').toLowerCase();
    log.debug("Leaving directoryTierOf(). A device of a " + kind + ".");
    return kind === 'application' ? 'global' : 'cell';
  }
  if (isGroupDn(dnKey)) {
    log.debug("Leaving directoryTierOf(). A group.");
    return 'split';
  }
  log.debug("Leaving directoryTierOf(). Global.");
  return 'global';
}

// ---------------------------------------------------------------------------
// A GROUP, SPLIT AND JOINED. The global half is the entry with every member
// that is NOT a person; the cell half carries ONLY the person members, under
// the same DN, in an entry that is never restored on its own — `joinGroup()`
// puts it back into the global half at load, and a cell half whose group has
// no global half is dropped with a warning (the group was deleted in another
// cell while this one still held members of it).
//
// A member value is a DN; it is a person when `isPersonDn()` says so. The
// comparison is on the value as written, lower-cased, because a member
// attribute holds DNs in whatever spelling the writer used.
// ---------------------------------------------------------------------------
/**
 * Splits a group's attributes into the global half and the cell half.
 *
 * @param attrs - the group's attributes
 * @returns `{ global, cell }`: two attribute maps; `cell` holds only the
 *   member attributes, and only their person values
 */
function splitGroup(attrs) {
  log.debug("Entering splitGroup().");
  const globalHalf = {};
  const cellHalf = {};
  Object.keys(attrs || {}).forEach(function (name) {
    const lower = name.toLowerCase();
    const values = Array.isArray(attrs[name]) ? attrs[name] : [attrs[name]];
    if (MEMBER_ATTRIBUTES.indexOf(lower) < 0) {
      globalHalf[name] = attrs[name];
      return;
    }
    const byName = NAME_MEMBER_ATTRIBUTES.indexOf(lower) >= 0;
    const people = values.filter(function (one) {
      return byName || isPersonDn(String(one));
    });
    const others = values.filter(function (one) {
      return !byName && !isPersonDn(String(one));
    });
    // An EMPTY member attribute stays on the global half: `groupOfNames`
    // requires one, and the directory's own convention for an empty group
    // is decided by the directory, not here.
    if (others.length || !people.length) {
      globalHalf[name] = others;
    }
    if (people.length) {
      cellHalf[name] = people;
    }
  });
  log.debug("Leaving splitGroup().");
  return { global: globalHalf, cell: cellHalf };
}

/**
 * Puts a group's cell half back into its global half.
 *
 * @param globalAttrs - the global half's attributes
 * @param cellAttrs - the cell half's (member attributes only)
 * @returns one attribute map, members de-duplicated
 */
function joinGroup(globalAttrs, cellAttrs) {
  log.debug("Entering joinGroup().");
  const out = Object.assign({}, globalAttrs || {});
  Object.keys(cellAttrs || {}).forEach(function (name) {
    const lower = name.toLowerCase();
    if (MEMBER_ATTRIBUTES.indexOf(lower) < 0) {
      return;
    }
    const existing = Object.keys(out).filter(function (one) {
      return one.toLowerCase() === lower;
    })[0] || name;
    const have = (Array.isArray(out[existing]) ? out[existing]
                  : (out[existing] === undefined ? [] : [out[existing]]))
      .map(String);
    const seen = {};
    have.forEach(function (one) {
      seen[one.toLowerCase()] = true;
    });
    const add = (Array.isArray(cellAttrs[name]) ? cellAttrs[name]
                 : [cellAttrs[name]]).map(String).filter(function (one) {
      const k = one.toLowerCase();
      if (seen[k]) {
        return false;
      }
      seen[k] = true;
      return true;
    });
    out[existing] = have.concat(add);
  });
  log.debug("Leaving joinGroup().");
  return out;
}

// ---------------------------------------------------------------------------
// THE MINTED STORES. Every `persist:` handle in the tree is in exactly one of
// these two lists; the reason for each GLOBAL one is beside it, because a
// store is cell-tier by nature (it is minted here, or it is somebody's) and a
// global one is the exception that has to be argued.
//
// **A REPLAY SET THAT A CLIENT CHOOSES THE KEYS OF IS GLOBAL**: a DPoP proof's
// `jti`, a Kerberos authenticator, a GNAP signed request. Every cell answers
// on the same public name, so a proof accepted in one cell is valid in all of
// them, and a replay set per cell would accept it once per cell. A nonce THIS
// service issued (ACME, SCIM digest, attestation challenges) stays in the
// cell: it is only valid where it was issued, so a replay elsewhere is
// refused as unknown. The global ones are eventually consistent across cells
// — a replay presented at two cells inside the replica lag is accepted at
// both — which is the same window a single cell had before its barrier, and
// is said rather than hidden.
// ---------------------------------------------------------------------------
const GLOBAL_MINTED = {
  // AGENT HOSTS AND RESTRICTION HOLDS (#3028), global for the reason
  // `ou=agents` and `ou=delegations` are: every cell answers an agent's
  // token request. A hold in one cell only would let the same agent
  // through at the next, so it is kept where a revoked token's jti is. A
  // hold names the person it protects by DN, as a delegation does; it
  // carries nothing else of theirs.
  'agents.hosts': 'the agent hosts of a realm',
  'agents.holds': 'the restriction holds on a realm\'s agent hosts',
  // The hosts each agent was issued on, which a hold at any of them stops,
  // is asked at every cell for the same reason. It names hosts only.
  'agents.boundHosts': 'the agent hosts each agent was issued on',
  // A notice about one, for the person and the administrators, each of whom
  // reads it in the cell they are homed in and not where the hold was
  // placed. It carries what the hold does, and who acted.
  // The signed accountability record: digests, and one person's DN.
  'agents.accountability': 'the signed accountability record of the agents',
  'agents.notices': 'what a realm\'s people were told about their agents',
  // An execution session terminated in one cell must stop its tokens in
  // every cell, and a token bound at one audience is bound at all of them.
  // Both rows are ids and an audience. What a session was FOR names a
  // person, so `agents.correlation` is cell-tier.
  'agents.sessions': 'the execution sessions of a realm\'s agents',
  'agents.exchanges': 'the agent, session and audience a token is bound to',
  // What is known of an agent's risk: an agent that is HIGH or marked as
  // compromised in one cell must be refused in every cell. A row names the
  // agent, a score and, where an administrator scored it, who did.
  'risk.agentAssessments': 'the risk assessments of a realm\'s agents',
  'risk.agentCompromises': 'the agents of a realm marked as compromised',
  // Configuration, which every cell must hold the same copy of.
  'authorization_servers.profiles': 'the named authorization servers',
  // The audit export destinations (#641): a URL, a format and a sealed
  // credential each, no personal data, and every cell delivers its own
  // events to the same ones. Each cell's position in its own ring is
  // `audit.export.cursors`, which is cell-tier with the ring it walks.
  'audit.export.destinations': 'where a realm\'s audit events are ' +
    'delivered',
  // Whether a realm's administrative device requirement is ARMED (#2179):
  // one row, when it was armed, and nobody's data (who and through which
  // device are on the audit row). A latch every cell must honour alike.
  'devices.adminRequirement': 'whether a realm\'s administrators need a ' +
    'compliant registered device yet',
  // What a federation relationship registered at its partner (#2737): the
  // client, the issuer and a fingerprint of the keys and algorithms its
  // signing depends on, keyed by the relationship. Configuration of the
  // relationship, which every cell signs in through alike: a cell holding
  // its own copy would re-register the client once per cell.
  'federation_sp.registrations': 'what each federation relationship ' +
    'registered at its partner',
  // A realm's sign-in logo (#717): configuration every cell's sign-in
  // pages draw, as the mail templates are.
  'branding.assets': 'a realm\'s sign-in logo',
  // The RSA keys under the XML signature floor a realm's CONFIGURATION held
  // when 1.2.0 first ran (#2404): applications', federation partners' and
  // trust anchors' certificates, named by their identifiers; every cell must
  // honour them alike. People's keys are the cell-tier
  // `saml.xmlRsaGrandfatheredPeople` (the review of #2408, B3).
  'saml.xmlRsaGrandfathered': 'a realm\'s RSA keys registered before ' +
    'the XML signature floor',
  // When a realm's grace for Kerberos keys derived below krb5.s2kIterations
  // began (#2618): one row, an instant, nobody's data; every cell must
  // refuse those keys from the same day (`kerberos/krb5_s2k_grace.js`).
  'krb5.s2kGraceStart': 'when a realm\'s grace for old-count Kerberos ' +
    'keys began',
  // What the daily audit of a realm's pinned certificates last found (#1360):
  // the certificates are configuration every cell relies on alike.
  'pki.pins.lastAudit': 'what a realm\'s pinned certificate audit last ' +
    'found',
  // A remote PEP's last heartbeat and counters (#1882), kept beside its
  // ou=peps entry instead of in it. The entry is global, and every heartbeat
  // used to rewrite it, so every cell's console saw it; this keeps that. A
  // row is a component's name, times and counts — nobody's data.
  'xacml_pep_registry.liveness': 'a remote PEP\'s last heartbeat and ' +
    'counters',
  // ADMINISTRATOR ACTS HELD FOR A SECOND ADMINISTRATOR (#2166): a held
  // realm deletion, CA re-key or KEK rotation is control-plane state, and
  // every cell's console must show it and let it be decided. A row names
  // the two administrators and the operation's body; no resident's data.
  'dualControl.requests': 'administrator acts held for a second ' +
    'administrator',
  // The request worker threads a front reaped (#2825), read by the
  // dual-control job wherever it runs: global, as the requests are.
  'dualControl.goneThreads': 'the request worker threads that have gone',
  'mail.templates': 'a realm\'s wording of its messages',
  'oauth2.commandIssuer': 'the issuer a realm\'s provider commands use',
  'oauth2.commandMetadata': 'what each client says it supports',
  // Clients that describe themselves (#3516): public documents, and an
  // application entry is held in every cell.
  'oauth2.clientIdDocuments': 'when each client\'s metadata document was read',
  'oauth2.clientIdLogos': 'the copied logos of those clients',
  'oauth2.clientIdService': 'the documents a realm publishes for developers',
  'oidfed.registerGeneration': 'the OpenID Federation register generation',
  'signing.history': 'the signer generations every cell publishes',
  // When each credential signer and request-decryption key was first seen
  // (#2220): the age the scheduled rotations count, of keys every cell holds
  // alike. A kid and an instant; nobody's data.
  'keys.renewalClock': 'when each rotated key was first seen',
  // When the service's key-encryption key was first seen (#2320, the daily
  // keys.kek-age job, ASVS 5.0.0 13.3.4): the key every cell's data keys are
  // wrapped under, so one clock for all of them. A fingerprint of the key's
  // name and an instant; nobody's data.
  'keys.kekAge': 'when the service\'s key-encryption key was first seen',
  'spiffe.authorities': 'the SPIFFE trust domain authorities',
  'spiffe.federatedBundles': 'the SPIFFE federated bundles',
  'spiffe.sigstoreTuf': 'the Sigstore TUF trust root',
  'ssf.relationshipStreams': 'the Shared Signals stream each federation ' +
    'relationship holds at its partner',
  'vc_claims.state': 'the credential claim selections of a realm',
  'vc_verifier_config.state': 'the OpenID4VP verifier configuration',
  // One list per realm, published by every cell: a credential issued in one
  // cell and revoked in another must show revoked everywhere.
  'vc_status.entries': 'the status list bits every cell publishes',
  // The W3C VC API's credential-to-index map (#598), for its reason: a
  // status change may reach any cell, and the index it names is in the list
  // above. A row is a credential id the caller chose and an index — nobody's
  // data.
  'vc_api.issued': 'the status index of each credential the W3C VC API ' +
    'issued',
  // The same argument for access tokens (#432): one list per realm, and a
  // token revoked in one cell must read INVALID in every cell's copy. A row
  // is an index, a jti and an expiry — nobody's data.
  'access_token_status.entries': 'the access-token status list every cell ' +
    'publishes',
  // The bits of that list that are revoked (#820 part 3), for the list's
  // reason: a token revoked in one cell reads INVALID at every other.
  'access_token_status.invalid': 'the revoked bits of the access-token ' +
    'status list every cell publishes',
  // The revocation identifiers of revoked biscuit tokens (#432), which a
  // resource server reads from whichever cell it reaches.
  'gnap.biscuitRevocations': 'revoked biscuit tokens\' revocation ids',
  // A revocation reaches every cell, or a token revoked in one is live in
  // the next (#98 §5).
  'admin_stats.revokedJtis': 'revoked token ids',
  'admin_stats.revokedArtifacts': 'revoked artifacts',
  'admin_stats.revokedAssertionIds': 'revoked assertion ids',
  // When a withdrawn or deleted application's tokens ended (#3426), for the
  // same reason: a token used in another cell is refused there too. A row
  // is a client_id and two instants.
  'applications.tokenEnds': 'when withdrawn or deleted applications\' ' +
    'tokens ended',
  // Client-chosen replay keys — see the block above.
  'dpop.seenJtis': 'DPoP proof ids already seen',
  'krb5.replayCache': 'Kerberos authenticators already seen',
  'gnap.replay': 'GNAP signed requests already seen',
  // A resource server's registered resource set (RFC 9767 section 3.4) is
  // configuration about a resource server, with nothing of anybody's in it,
  // and its reference is written into grant requests a client may send to
  // any cell: held in one cell, a set registered there would be unknown at
  // every other. Written when an RS registers a set it has not registered
  // before, which is rare and administrative (#98 section 3).
  'gnap.resources': 'the resource sets GNAP resource servers registered',
  // THE OUTBOUND SCIM CLIENT'S PAUSE (#553 section 5): a 429 or a 5xx seen by
  // any cell pauses the client in every cell, and one probe goes for the
  // whole service, so a struggling service provider is not sent N cells'
  // worth of load. A row is a client id, a failure count, two times and the
  // probe's row id — nobody's data — and it is written only on a failure and
  // on the recovery.
  'scimClient.pause': 'the outbound SCIM clients\' shared backoff pause',
  // YK-VAL clients (#1955 P5): an operator's client id and a sealed HMAC
  // key. Every cell answers /wsapi/2.0/verify, so the clients are one list.
  // A row names no person.
  'yubiotp.ykvalClients': 'the YK-VAL clients a realm accepts',
  // A YK-VAL nonce is chosen by the client and is valid at every cell that
  // answers the endpoint. A replay set per cell would accept it once per
  // cell. A row is a client id and a nonce — the OTP is not stored.
  'yubiotp.nonces': 'YK-VAL nonces already accepted',
  // THE SSH CERTIFICATES A REALM ISSUED (the #1955 review; they were on the
  // global PKI row until then): one KRL per realm, published by every cell,
  // so a certificate issued in one cell and revoked in another must be on
  // every cell's KRL. A row is a serial, a key fingerprint, two times and
  // the owner's urn:uuid subject — what the PKI row held, globally.
  'ssh_user_ca.issued': 'the SSH user certificates a realm issued',
  // THE DEVICES AND KEYS A REALM REFUSES (#3147): a hardware token reported
  // stolen in one cell must be refused in every cell, whoever offers it. A
  // row is a maker, a serial or a key's hash, a reason and times. It names
  // no person: the token register, in the cell, says who held it.
  'hardware_tokens.blocks': 'the lost and stolen devices a realm refuses',
  // CONDITIONAL ACCESS POLICIES (#1396): the documents an administrator
  // saved. Configuration every cell enforces alike: a policy saved in
  // one cell must refuse, step up or restrict in every cell. A document
  // names conditions and actions, not a person. The decision log, the
  // signal types and the stored caps are cell-tier: each is somebody's.
  'conditionalAccess.policies': 'a realm\'s conditional access policies'
};

// Cell-tier: minted here, or somebody's. Listed rather than defaulted — see
// the header.
const CELL_MINTED = [
  // `attribute_sources.status` and `federation.unmapped` (#94) are
  // OBSERVATIONS of this cell's own traffic: a source's last error can name
  // the person it was looking up, and the names a partner sent arrived at
  // somebody's sign-in. Each cell's console shows what that cell saw.
  // A workload-evidence link (#3028) is one person's, mailed and used in
  // the cell that offered it, and its claim is that cell's. A host's
  // sessions are what this cell authenticated, as its other sessions are.
  // What happened in an execution session names whom it was for. Why this
  // cell permitted or refused an agent (#3028) is its own traffic, and so is
  // how often.
  // A transaction waiting for approval names the people asked and a payee,
  // and is answered in the cell that asked.
  'agents.explanations', 'agents.explanationDrops', 'agents.refusals',
  'agents.evidence', 'agents.hostSessions', 'agents.correlation',
  // The agents' counters, and which agents each host session has met.
  'admin_stats.agentCounts', 'admin_stats.agentHostCounts',
  'admin_stats.agentHostAgents',
  'agents.approvals', 'agents.standing',
  'acme.accountKeys', 'acme.accounts', 'acme.authorizations',
  'acme.certificates', 'acme.orders', 'acme.renewalInfo', 'acme.usedNonces',
  // AuthZEN access requests, the denial record an evaluation_id resolves
  // (#1204) and their index (#1180): a request names the person it is about
  // and the approver who decided it — somebody's, made in this cell. A PEP
  // polls the cell it submitted to.
  'authzen.accessRequestDenials', 'authzen.accessRequestIndex',
  'authzen.accessRequests',
  // A browser's account set and its selection tickets (#561), and their
  // counters: a browser and its sessions are pinned to one cell.
  'admin_stats.accountCounts', 'authn.accountSets', 'authn.accountTickets',
  'admin_stats.artifacts', 'admin_stats.calls', 'admin_stats.claimSets',
  'admin_stats.nums', 'admin_stats.scimCounts', 'admin_stats.tokenHolders',
  'admin_stats.tokens',
  'admin_stats.users', 'attribute_sources.status', 'audit.events',
  // A destination's cursor over THIS cell's audit ring (#641), beside the
  // ring itself: another cell's cursor would point into events it never held.
  'audit.export.cursors',
  // Conditional access (#1396) remembered about a person, in the cell
  // that decided it. History is this cell's decision log, as the audit
  // ring is. Signals are the CAEP and RISC types seen for a person, kept
  // in the person's HOME cell, where their sign-ins are decided.
  // Restrictions are the session caps an enforcing allow stored for them.
  // The policy documents are global, above: every cell enforces those.
  'conditionalAccess.history', 'conditionalAccess.signals',
  'conditionalAccess.restrictions',
  'audit.nums', 'authn.pending',
  // People's stored certificates under the XML RSA floor when 1.2.0 first
  // ran (#2404): they name the person, so they are the cell's, with a mark
  // per cell (`common/xml_rsa_grandfathered.js`).
  'saml.xmlRsaGrandfatheredPeople',
  // Whether a realm's keytab exports were read from its audit log (#2404):
  // the audit log and the people are the cell's.
  'krb5.keytabBackfill',
  // A certificate sign-in handoff (#2012): a pending sign-in's, bound to a
  // browser's session, beside the pending sign-in itself.
  'tls.certificateHandoffs',
  'authn.pendingMfa', 'authn.pendingPasswordChange', 'authn.sessions',
  'authn.webauthnCredentials', 'authorization_details.consented',
  'caep.register', 'cells.deliveries', 'cells.exports', 'cells.projections',
  'claim_attributes.selections', 'consent_screen.pending',
  'credentials.pendingBackupCodes', 'credentials.pendingKeys',
  // A person's published DIDs' index (#1291): a random id to the person it
  // belongs to — somebody's, beside their entry in this cell.
  'did.personDids',
  // A person's profile photo (#719): their image, beside their entry in this
  // cell, and reached by an id stamped with the cell that minted it.
  'profilePhoto.images',
  // An administrator's enrolment for somebody (#945). Keyed by both
  // names, so it cannot share pendingKeys, and it is this cell's
  // ceremony in the same way: the begin and the finish may be two nodes
  // of this cell, and no other cell's.
  'credentials.pendingAdminKeys',
  'credentials.pendingTotp', 'delegation.acts', 'devices.challenges',
  // A pending self-registration sign-up (#1395, email-first): somebody's
  // address and the digest of the link mailed to it, minted here; its
  // token is stamped with this cell, and step 2 is relayed to it.
  'registration.signups',
  // What the Android attestation recheck last covered in this cell (#615).
  'devices.androidRecheck',
  'devices.events', 'dpop.issuedNonces', 'federation.signalBlocks',
  'federation.unmapped', 'federation_sp.contexts',
  // A partner's refresh token held for one session (#930): the session's
  // cell's, as the session is.
  'federation_sp.partnerRefresh',
  // The hardware token register (#1955): a token is somebody's — its
  // holder's — and is attested where their keys were registered, so it is
  // kept beside their entry in this cell.
  'hardware_tokens.register',
  // How far the job that blocks the devices reported lost before 1.3.0 has
  // read this cell's register (#3147).
  'hardware_tokens.oldLosses',
  // The OATH token inventory (#1955 P4): an imported token becomes
  // somebody's, its secret on their entry in this cell, so the row that
  // described it (and, until it is assigned, held that secret sealed) stays
  // beside the entry.
  'oath_tokens.inventory',
  // A YubiKey OTP inventory and the public-id index (#1955 P5): an
  // unassigned token's secret, and once assigned the person it names.
  // Somebody's, beside their entry in this cell. The YK-VAL clients and
  // the nonce replay set are global, above.
  'yubiotp.inventory', 'yubiotp.publicIds',
  // A person's OpenPGP registration challenge and their Web Key Directory
  // publication (#1955 P6): somebody's, beside their entry in this cell.
  'openpgp.challenges', 'openpgp.wkd',
  // The classical OpenPGP keys kept beside a post-quantum one, and until
  // when (#2009 P2): somebody's, beside their entry in this cell.
  'openpgp.classicalKept',
  // What a PIV re-issue replaces, until the new certificate is first used
  // (#2009 P3, D5): somebody's certificates, beside their entry.
  'piv.supersedes',
  // When each certificate a person holds expires, and which reminder steps
  // they were told at (#2247): somebody's, beside their entry in this cell.
  'credential_expiry.due',
  // The TLS client and message-signing certificates each holder holds, by
  // serial and expiry (#2373): the cap's count, somebody's, beside the entry.
  'tls_client_certificates.held',
  // A signing key pair's issuance in flight, for crash recovery (#2373's
  // review): somebody's, beside their entry in this cell.
  'person_assertions.pending',
  // Who still has a replaced key pair waiting to be put on a CRL (#2373's
  // review): somebody's, beside their entry in this cell.
  'person_assertions.listPending',
  // The TLS certificate revocations owed (#2373's follow-up): somebody's,
  // beside their certificates' index in this cell.
  'tls_client_certificates.owed',
  // When a person's oldest identity-verification evidence was verified,
  // and when they last signed in or were disabled (ASVS 5.0.0 14.2.7):
  // somebody's, beside their entry in this cell.
  'identity_assurance.evidenceDue', 'account_review.activity',
  'gnap.approvers', 'gnap.continuations', 'gnap.grants', 'gnap.instances',
  'gnap.interactions', 'gnap.manageHandles', 'gnap.manageValues',
  'gnap.movedGrants', 'gnap_monitor.counters', 'gnap.spend', 'gnap.tokens',
  // What the validation door answered in this cell (#1360): counters, as the
  // monitors' are.
  'pki.door.counts',
  'gnap.tokenValues', 'gnap.userCodes', 'gnap.userRefs', 'krb5.principals',
  // USER-MANAGED ACCESS (#1168): every one of its six stores is somebody's
  // or minted here. A registered resource names its OWNER, a person, and
  // was registered where their resource server arrived; an owner's policy
  // document IS the person's data; a permission ticket, a PCT and an RPT
  // record are minted at the endpoint that issued them and name the
  // requesting party; a pending approval names the owner it waits for.
  // None is configuration every cell must hold the same copy of.
  'uma.ownerPolicies', 'uma.pcts', 'uma.pending', 'uma.resources',
  'uma.rpts', 'uma.tickets',
  'ldap.clusterConnections', 'ldap.clusterSignOuts', 'mail.outbox',
  'mail.preferences', 'oauth2.attestationChallenges', 'oauth2.authzCodes',
  'oauth2.backchannelDeliveries', 'oauth2_bcp.grantTokens',
  'oauth2_bcp.refreshFamilies', 'oauth2_bcp.refreshTokens',
  'oauth2_bcp.transactions', 'oauth2.cibaDeliveries', 'oauth2.cibaRequests',
  'oauth2.claimSourceFlows', 'oauth2.commandAccounts',
  'oauth2.commandCallbacks', 'oauth2.commandDeliveries',
  'oauth2.deviceCodes', 'oauth2.ephemeralSubjects',
  // An opaque access token's claims (#501), minted in this cell the way an
  // authorization code is. The handle is stored as a digest.
  'oauth2.opaqueAccessTokens',
  // Work that goes on at a further authorization server (#3513): one
  // person's, under a sign-in or a grant of this cell. The handle is stamped
  // and stored as a digest.
  'oauth2.continuationChains', 'oauth2.continuationHops',
  'oauth2.continuationIssued',
  'oauth2.grantIssued', 'oauth2.grants', 'oauth2_monitor.counters',
  'oauth2.pushedRequests', 'oauth2.redeemedCodes', 'oauth2.tenantCommandRuns',
  // The rest of a large authorization change's revocations (ASVS 5.0.0
  // 8.3.2): names this cell's people and clients, whose tokens are here.
  'oauth2.authorizationRevocations', 'oauth2.authorizationRevocationChunks',
  'oidc_rp.flows',
  // When a person was first asked a post-login activity, until when they put
  // it off, and when they did it (#1096): somebody's, minted at their sign-in.
  'post_login.progress',
  // A hardware-token loss that left no passkey or PIV credential (#2013):
  // one person's marker, written at the loss and read at the next sign-in.
  'post_login.lost_token',
  // The learned passkey clients (#1112): which browsers failed an ML-DSA
  // registration here, with a digest of each person who failed. An
  // OBSERVATION of this cell's own traffic, as `attribute_sources.status`
  // is, and keyed by people, so it stays in the cell.
  'passkey_clients.learned',
  // The passkey history (#1109): a realm's counts per day — people by kind,
  // passkeys by algorithm, each named profile's population. Counted from
  // this cell's people, as the passkey report's baseline is, so it stays
  // with them.
  'passkey_report.history',
  // A started post-login activity (#1111, #1123) and what its runs did: the
  // record names the administrator who started it, and its run row holds a
  // key cursor that is a person's DN — and it walks this cell's people.
  'post_login.activityRuns', 'post_login.activities',
  // What this cell set out to change at a partner and has not recorded the
  // result of (#1590): its own job recovers it, beside the process that
  // made the call.
  'persistence.remoteIntents',
  // The reports application's definitions, jobs and reporter stamp (#956).
  // A report reads this cell's people and its artifact holds them, so the
  // job and its definition are this cell's; the stamp names a node, and a
  // node is a member of one cell.
  'report.control', 'report.definitions', 'report.jobs',
  'risc.register', 'saml11_sso.artifacts',
  'saml11_sso.assertionsById', 'saml11_sso.pendingFlows', 'saml2.mdqRefusals',
  'saml2_sso.artifacts', 'saml2_sso.pendingRequests',
  'scep.transactions', 'scheduler.runs', 'scim.digestCounts',
  'scim.digestNonces', 'scim.hobaChallenges', 'scim.hobaSeen',
  // The outbound SCIM client's (#552) deliveries, links and last
  // reconciliation: a person is pushed from their home cell, so what was
  // sent for them, and the service provider's id for them, stay in that cell
  // (#553 section 1). The PAUSE is `scimClient.pause`, global, above.
  'scimClient.deliveries', 'scimClient.links', 'scimClient.state',
  // What a client keeps out of its provider (#2733): beside the links.
  'scimClient.keptOut',
  'security.rateLimitBuckets', 'spiffe.joinTokens',
  'spiffe.recordedConnections', 'spnego.pending',
  'ssf_dead_letter_report.sweeps', 'ssf.owedSignals',
  'ssf.relationshipInbox', 'ssf.relationshipLocks',
  // An announcement a surface's receiver took in (#1086), for its own tabs:
  // minted here, beside the inbox it came out of.
  'ssf_receivers.announcements',
  // The newest thing of each kind that waits for a person (#3322), kept an
  // hour for the portal tabs they have open.
  'attention.newest',
  // The relying parties a sign-on session carried when it ended (#2234),
  // for a few minutes, so the event that ended it still reaches them: a
  // session's own facts, minted here beside the sessions.
  'ssf_application_sessions.ended',
  'ssf_receivers.inbox', 'ssf_streams.deadLetters', 'ssf_streams.queued',
  'ssf_streams.streams', 'tls.listenerAnnounced',
  // Each node's own listener key (2026-10-08), sealed: a node is a member of
  // one cell, and its key never leaves that cell's store.
  'tls.listenerKeys', 'tls.presentedChains',
  // The tickets of full handshakes whose client chain passed its checks,
  // per listener (#3105): a session the cell's ticket key resumes is held
  // to its ticket's row, so beside that key.
  'tls.verifiedTickets',
  // The server name a TLS 1.2 ticket was made under (#507), beside the
  // chain it presented: both are what a node that did not make the ticket
  // needs when the shared ticket key brings the session to it.
  'tls.ticketNames',
  'tls.sessionTicketKey', 'vc_issued.byNotification', 'vc_issued.bySubject',
  'vc_issued.credentials',
  'vc_issuer.lastCredentialRequest', 'vc_issuer.notificationIds',
  'vc_issuer.vciNonces', 'vc_offers.credentialOffers',
  'vc_offers.deferredAccessTokens', 'vc_offers.deferredTransactions',
  'vc_offers.issuerStates', 'vc_offers.preAuthorizedCodes',
  'vc_offers.signingAlgTokens', 'vc_trusted_list.state',
  'vc_verifier.vpRequests', 'vc_verifier.vpTransactions',
  // A remote PEP's Basic tickets (#1760): a person's sign-in, handed to the
  // PEP that asked this cell, and looked up by it alone.
  'xacml.pepTickets',
  // What each bound embedded PEP was last sent (#2028): a token per PEP,
  // written by the pulls this cell answered and read by the change it
  // decides on. Its PEPs pull here; another cell keeps its own.
  'xacml.pepTokens',
  'xacml_monitor.counters'
];

// Handles made per owner at run time (`enrollment_monitor.<family>`), and
// the stores the in-process tests declare, which never reach a database but
// must not be refused as unclassified when a test runs the tiered driver.
const CELL_PREFIXES = ['enrollment_monitor.', 'test.'];

// ---------------------------------------------------------------------------
// THE SCHEDULER JOBS THAT ACT ON GLOBAL STATE (#98). A cluster job runs once
// per cluster, and a cell IS a cluster — so a job whose work is the global
// tier's (rotating a realm's signing keys, the krbtgt key, a SPIFFE authority,
// the OpenID Federation key; expiring a client secret; purging the global
// used-assertion history or the global tier's expired minted rows and
// tombstones) would
// run once PER CELL if its run were claimed in the cell's database. Their
// runs are claimed in the global tier instead, under `GLOBAL_RUN_SCOPE`, so
// exactly one cell runs each slot. Every other job's work is what its own
// cell holds, and it runs in every cell.
// ---------------------------------------------------------------------------
const GLOBAL_JOBS = [
  'signing.rotate', 'signing.retire', 'signing.rotate-now',
  'krb5.krbtgt-rotate', 'krb5.krbtgt-rotate-now',
  // The renewals of #2220: a CA row, a realm's key set and a service
  // principal's entry are the global tier's, so one cell renews each.
  'krb5.service-key-rotate', 'pki.ca-renew',
  // The register of CA keys in the HSM is the service CA row's (#2354).
  'pki.hsm-key-destroy',
  'keys.credential-signer-rotate', 'keys.encryption-key-rotate',
  'oidfed.key-rotate', 'oidfed.key-rotate-now', 'oidfed.collection-crawl',
  'oidfed.registrations-expire', 'federation.encryption-key-retire',
  'federation.client-certificate-renew',
  'spiffe.authority-rotation', 'spiffe.sigstore-tuf-refresh',
  'oauth2.client-secret-expiry', 'oauth2.used-assertion-purge',
  'saml2.sp-metadata-refresh', 'ssf.stream-maintenance', 'ssf.foreign-poll',
  // The global tier's half of the minted expiry purge (#695): before it was
  // a job of its own every cell's leader purged the one global sts_minted.
  // The cell's half, persistence.minted-expiry-purge, runs in every cell.
  'persistence.minted-expiry-purge-global',
  // The YK-VAL nonce map is global (a client-chosen replay key). One cell
  // sweeps it; every cell would each drop the same rows.
  'yubiotp.nonce-sweep',
  // The record that an application's tokens ended is global (#3426), so
  // one cell sweeps it.
  'applications.token-ends-sweep',
  // And the global tier's tombstone sweep, for the same reason (#1313);
  // the cell's half, persistence.tombstone-purge, runs in every cell.
  'persistence.tombstone-purge-global',
  // The transaction registry (#2447) is one table for the installation. The
  // redeem is a conditional UPDATE on the writer — the same installation-wide
  // reason as `ssh_user_ca.issued`, and not a minted row, because a replica
  // would let two cells both accept one identifier. One cell runs each sweep.
  'transactions.expire', 'transactions.purge-body',
  'transactions.purge-tombstone', 'transactions.retire-pending'
];
// The claim scope a global job's run is claimed under.
const GLOBAL_RUN_SCOPE = 'scheduler.run.global';
// THE CLAIM `common/pki.js` TAKES BEFORE IT BUILDS A ROOT, A PROCESS BRANCH
// OR A REALM'S BRANCH (`oneBuildInTheCluster()`). Every certificate
// authority row is `sts_keys`, a WHOLE global table, so the builders the
// claim has to exclude are every cell's, not one cell's. Kept in the cell's
// database it excluded only the processes of one cell: two cells could each
// win it and each build a branch of one realm, the row's first-writer-wins
// merge the only arbiter left between them — and a cell whose build lost had
// already certified keys under the Issuing CAs it threw away. GitHub
// Actions run 43642810770's `cells` mode published two JOSE Signing CAs, two
// Intermediates and two XML Signing CAs of one name in three realms
// (`sts_pki_distribution_points`: "jose.crl is named by certificates of two
// different authorities"), where the `cluster` mode, one database, did not.
const PKI_BUILD_SCOPE = 'pki.build';
// THE START'S LOOK AT THE REVOCATIONS KEPT OFF THE ROOT'S LIST (#3228,
// `common/pki_revocation.js`): it writes the service's row, for that reason.
const ROOT_REVOCATIONS_SCOPE = 'pki.root-revocations';
// A YK-VAL NONCE (the #1955 review, `common/yubiotp_store.ts`): chosen by
// the client and valid at every cell that answers the endpoint, so the
// claim that spends it is the whole service's, `yubiotp.nonces`' reason.
const YKVAL_NONCE_SCOPE = 'yubiotp.ykval-nonce';
// The claim scopes kept in the global tier.
// The XACML policy repository's revision (#2352): its claim and its
// counter. The repository is `ou=policies`, which is GLOBAL (above), so the
// number every cell's PEPs compare against is the global tier's — a
// counter per cell would hand two cells' changes one number.
const POLICY_REVISION_SCOPE = 'xacml.policy-revision';

// A STATUS-LIST INDEX, and one change of its status (#1590,
// `oid4vc/vc_status.ts`): the list is one per realm for every cell
// (`vc_status.entries`), so two cells may neither allocate one index to two
// credentials nor each change it.
const STATUS_INDEX_SCOPE = 'oid4vci.status-index';
const STATUS_CHANGE_SCOPE = 'oid4vci.status-change';

// THE ONE DECISION OF A HELD ADMINISTRATOR ACT (#1590,
// `admin-core/dual_control.ts`): the request is the global tier's, so its
// claim is too, or two cells could each decide it.
const DUAL_CONTROL_SCOPE = 'admin.dual-control';

// ONE CHANGE OF A NAMED AUTHORIZATION SERVER (#1590,
// `oauth-oidc/authorization_servers.ts`): the profile is one row for every
// cell, so its changes are ordered across them.
const PROFILE_CHANGE_SCOPE = 'oauth2.authorization-server-change';

// ONE TRANSACTION OF AN AGENT (#3282, `common/agent_approvals.ts`): the
// delegation is every cell's, so what is asked for and used under it is
// claimed for all of them. The request itself stays in its cell.
const AGENT_TRANSACTION_SCOPE = 'agent-approval-ask';
const AGENT_SPEND_SCOPE = 'agent-approval';

const GLOBAL_CLAIM_SCOPES = [GLOBAL_RUN_SCOPE, PKI_BUILD_SCOPE,
                             ROOT_REVOCATIONS_SCOPE,
                             YKVAL_NONCE_SCOPE, POLICY_REVISION_SCOPE,
                             STATUS_INDEX_SCOPE, STATUS_CHANGE_SCOPE,
                             DUAL_CONTROL_SCOPE, PROFILE_CHANGE_SCOPE,
                             AGENT_TRANSACTION_SCOPE, AGENT_SPEND_SCOPE];

// THE COUNTERS KEPT IN THE GLOBAL TIER (#2352). Every other counter — a
// WebAuthn signature count, a TOTP step, an HOTP counter — is a credential's,
// homed with its person in the cell. The runs of an agent's standing approval
// (#3282, `common/agent_standing.ts`) are counted for every cell.
const GLOBAL_COUNTER_SCOPES = [POLICY_REVISION_SCOPE, 'agent-standing'];

/**
 * Tells whether a scheduler job's work is the global tier's.
 *
 * @param id - the job id
 * @returns true for a job whose run is claimed in the global tier
 */
function isGlobalJob(id) {
  log.debug("Entering isGlobalJob().");
  log.debug("Leaving isGlobalJob().");
  return GLOBAL_JOBS.indexOf(String(id || '')) >= 0;
}

/**
 * Decides which tier a cluster claim is kept in.
 *
 * @param scope - the claim's scope
 * @returns 'global' or 'cell'
 */
/**
 * Decides which tier a counter (`cluster_counters.js`) is kept in (#2352).
 *
 * @param scope - the counter's scope
 * @returns 'global' or 'cell'
 */
function counterTierOf(scope) {
  log.debug("Entering counterTierOf().");
  log.debug("Leaving counterTierOf().");
  return GLOBAL_COUNTER_SCOPES.indexOf(String(scope || '')) >= 0 ? 'global'
                                                                  : 'cell';
}

function claimTierOf(scope) {
  log.debug("Entering claimTierOf().");
  log.debug("Leaving claimTierOf().");
  return GLOBAL_CLAIM_SCOPES.indexOf(String(scope || '')) >= 0 ? 'global'
                                                                : 'cell';
}

/**
 * Decides which tier a minted store is kept in.
 *
 * @param handle - the store's `persist:` handle
 * @returns 'global' or 'cell'
 * @throws an Error for a handle that is in neither list — see the header
 */
function mintedTierOf(handle) {
  log.debug("Entering mintedTierOf().");
  const name = String(handle || '');
  if (Object.prototype.hasOwnProperty.call(GLOBAL_MINTED, name)) {
    log.debug("Leaving mintedTierOf(). Global.");
    return 'global';
  }
  if (CELL_MINTED.indexOf(name) >= 0 ||
      CELL_PREFIXES.some(function (prefix) {
        return name.indexOf(prefix) === 0;
      })) {
    log.debug("Leaving mintedTierOf(). Cell.");
    return 'cell';
  }
  log.debug("Leaving mintedTierOf(). Unclassified.");
  throw new Error('persistence/tiers.js: the minted store "' + name + '" ' +
                  'is in neither the global nor the cell list. Every store ' +
                  'has to be classified — add it to one, with the reason if ' +
                  'it is global.');
}

/**
 * Tells whether a handle is classified at all, without throwing.
 *
 * @param handle - the store's `persist:` handle
 * @returns true when `mintedTierOf()` would answer
 */
function isClassified(handle) {
  log.debug("Entering isClassified().");
  let out = true;
  try {
    mintedTierOf(handle);
  } catch (e) {
    log.debug("Caught in isClassified(): " + ((e && e.message) || e));
    out = false;
  }
  log.debug("Leaving isClassified().");
  return out;
}

/**
 * Which store the tiers live in, one decision per stored thing (#98). A
 * leaf: no route.
 * @namespace
 */
module.exports = {
  directoryTierOf: directoryTierOf,
  isPersonDn: isPersonDn,
  isGroupDn: isGroupDn,
  splitGroup: splitGroup,
  joinGroup: joinGroup,
  mintedTierOf: mintedTierOf,
  isClassified: isClassified,
  GLOBAL_MINTED: GLOBAL_MINTED,
  CELL_MINTED: CELL_MINTED,
  CELL_PREFIXES: CELL_PREFIXES,
  MEMBER_ATTRIBUTES: MEMBER_ATTRIBUTES,
  GLOBAL_JOBS: GLOBAL_JOBS,
  GLOBAL_RUN_SCOPE: GLOBAL_RUN_SCOPE,
  PKI_BUILD_SCOPE: PKI_BUILD_SCOPE,
  ROOT_REVOCATIONS_SCOPE: ROOT_REVOCATIONS_SCOPE,
  isGlobalJob: isGlobalJob,
  claimTierOf: claimTierOf,
  counterTierOf: counterTierOf,
  POLICY_REVISION_SCOPE: POLICY_REVISION_SCOPE
};
