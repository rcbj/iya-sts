// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_proof.ts
//
// ---------------------------------------------------------------------------
// WHICH AGENT IS ASKING, BY A CREDENTIAL OF ITS OWN (#3597).
//
// rcbj's model (2026-12-29): Agent -> Agent Host -> Application. The host
// names the application, and the host's application is the OAuth client.
// Several agents may run on one host, and they share that client, so the
// client alone cannot say which of them is asking: "the authenticated client
// identity is also not a substitute for actor identity"
// (draft-ietf-oauth-identity-assertion-authz-grant-06, section 9.10). Each
// agent proves itself with a credential of ITS OWN, independent of the
// client, and this module is the one place that proof is turned into an
// agent and its host.
//
//   * `svidAgent(svid, realm)` takes a JWT-SVID and nothing else. It is
//     CLIENT-INDEPENDENT: it says which agent the workload is and which
//     hosts it runs on, for a door that has no client (and for the KAIF
//     work, #3625, where the agent is the SPIFFE ID in the actor claim).
//   * `agentOf(proof, client, realm)` is the token endpoint's question: the
//     client authenticated, and which of the agents on its host is this?
//     A proof must name exactly one agent, by that agent's own credential,
//     and that agent's host must name the client as its application. With
//     NO proof, a host with exactly one agent lets the host's client stand
//     for it (`via: 'alone'`, rcbj's third answer on #3597); once a second
//     agent is on the host, every one needs its own credential and no proof
//     is a refusal.
//
// THE FOUR PROOFS rcbj asked for are an RFC 8693 `actor_token` the agent
// signs with its own key, a JWT-SVID, mutual TLS with the agent's own
// certificate, and the agent's own key as its DPoP key. All four are here,
// and each names the agent by a credential the register holds for it:
//
//   kind          what it carries                 the credential it matches
//   jwt-svid      `svid`                          `spiffe`, its SPIFFE ID
//   actor-token   `token` (and `tokenType`,       `public-key`, the RFC 9278
//                 `request`)                      thumbprint of its `jwk`
//   dpop          `proof`: `dpop.ts`'s            `public-key`, the same
//                 `verifyProof()` answer          thumbprint, of its key
//   mtls          `request`: the TLS connection   `certificate`, the SHA-256
//                                                 of the DER it presented
//
// A `public-key` credential is the key's thumbprint and never the key (rcbj,
// 2026-12-29: keep no key material that is not needed), the way a
// `certificate` credential is a fingerprint. So the key travels with the
// proof: a DPoP proof always carries its `jwk`, and THIS SERVICE'S ACTOR
// TOKEN PROFILE requires one in the JWS header too (ID-JAG -06 leaves an
// `actor_token` to a profile, sections 4.3 and 9.10). One key may be both.
//
// THE ACTOR TOKEN PROFILE. A JWT (`tokenType`, where given, says so), its
// header a PUBLIC `jwk` (`crypto.publicJwkProblem()`), an asymmetric `alg`
// the key allows (and the key's own `alg` where it names one), `typ` absent
// or `JWT` so that no other typed JWT (`dpop+jwt`, `at+jwt`) is taken for
// one, and no `jku`, `x5u` or `x5c`: nothing is fetched and no other key is
// read. Its claims: `iss` and `sub` both `urn:uuid:` of the ONE agent the
// key is a credential of (a credential names its own holder, the actor
// profile's rule), no `act`, `aud` the realm's CONFIGURED token endpoint or
// issuer exactly as for an SVID (below), `exp` and `iat` both present, `exp`
// and `nbf` with NO leeway (rcbj, 2026-12-30, for a JWT-SVID; an agent's own
// assertion is held to the same), `iat` at most `oauth2.clockSkewS` ahead,
// a lifetime from `iat` (or now, if earlier) of at most
// `oauth2.jwtBearerMaxLifetimeS` (zero switches that ceiling off, as it does
// for an RFC 7523 grant), and a `jti`.
//
// AN ACTOR TOKEN IS SPENT ONCE, EVER. Its `jti` is claimed in
// `used_assertions.js` (format `jwt`, use `token-exchange`, the agent as
// issuer), the history every RFC 7523 assertion and every RFC 8693 actor is
// spent in: an atomic claim in the store (one `INSERT ... ON CONFLICT` on
// postgres, so two processes cannot both accept one), remembered until its
// `exp`. With the `request` given, the claim is reserved and becomes spent
// only when the response succeeds; without one it is spent at once. It is
// the LAST step, after the agent is placed on the client's host, so a token
// refused for anything else is not used up, and a history that is full or
// cannot be asked refuses rather than accepts it unrecorded.
//
// A DPoP PROOF IS `dpop.ts`'s. The door verifies it for the request it came
// with (method, URI, `iat`, `jti` once, nonce) and hands the answer here; a
// second verification would spend its `jti` twice. Here it has to be an
// accepted answer whose `jwk` thumbprints to its `jkt`.
//
// A CERTIFICATE IS READ OFF THE CONNECTION, by `oauth-oidc/mtls.js`'s
// `peerCertificate()`, never from anything a request carries. The recorded
// fingerprint is the trust, as RFC 8705 section 2.2's self-signed method has
// it, so no chain to the truststore is asked for; it has to be within its
// validity, with no leeway, and not refused on revocation where `app.js`'s
// verdict (`req.certificateRevocation`) refused it.
//
// NONE OF THIS DIFFERS BETWEEN DEVELOPMENT AND PRODUCT, and there is no
// setting for it. The proof is what tells two agents on one client apart, so
// one unverified in development would let any agent's runtime pass for any
// other; the client is still the host's application, and whatever the mode
// asks of a client is still asked of it. An agent offers a key or a
// certificate only once an administrator has recorded it, which is the
// opt-in, and a new install records none.
//
// ONE RULE SAYS WHICH AGENTS ARE ON A HOST, FOR EVERY PATH. An agent is on a
// host here when it holds a binding to one of the client ids of the host's
// application (`AgentHosts.clientIdsOf()`), or when it names the host
// (#3695). A binding is one of three:
//   * an OAuth client credential of its own, of one of those client ids (an
//     agent stored before #3695, which names no host, is placed this way
//     only, exactly as it was);
//   * THE HOST'S APPLICATION STANDING IN: an agent that names the host and
//     has no OAuth client and no outside platform's workload of its own, in
//     any state, has the host's application as its own (`agents.ts`,
//     `inherits()`). Its binding is never stored: it is as usable as the
//     agent is, and nothing suspends it but the agent's lifecycle, taking the
//     host off the agent, or the host's application;
//   * AN APPLICATION OF ITS OWN: an agent that names the host and has an
//     OAuth client of its own, of an application no host names, is on the
//     host by name and is told apart by that client (`via: 'own-client'`),
//     never by the host's. It is not counted among the host's client's
//     agents, because its runtime does not hold that client.
// A proof is taken only from an agent with an ACTIVE binding to the host's
// client, the agents that client may stand for are counted by every such
// binding short of revoked, and `svidAgent()`'s hosts are those its active
// bindings reach and those it names. An outside platform's registration
// names a host for its holds (`agent_question.ts`), and its agents are
// issued through the platform and not through the host's client, so it
// places no agent here: otherwise an agent nobody bound to the client could
// act through it. `bindingsTo()`, `hostsOfAgent()` and `agentsOnHost()` are
// the three methods that say it, and the agents on a host are read off the
// index (`host:<id>`) beside the client's slots, never by a walk.
//
// THE VERIFICATION IS SPIFFE'S, NOT THIS FILE'S, for an SVID. The SVID is
// checked by `spiffe/spiffe_ca.ts`'s `validateJwtSvid()`, the same call
// `oauth-oidc/agent_workload_actor.ts` makes, against this realm's trust
// domain or a federated one, with no leeway on `exp`. An actor token is
// verified by `crypto.verifyJwsAsync()`, and every thumbprint is
// `crypto.js`'s: no cryptography is done in this file.
//
// AN SVID, AND AN ACTOR TOKEN, ARE ADDRESSED TO THIS REALM AS IT IS
// CONFIGURED, never as a request names it. Its audience has to be the
// realm's token endpoint on the pinned public base
// (`helpers.pinnedBaseUrl('oauth-oidc')`, `global.publicBaseUrl` or the
// advertised listener's, with the realm's prefix) or its issuer
// (`oauth2.issuer` where it is pinned, the same base otherwise). A `Host`
// header chooses neither, so an SVID minted for another service's token
// endpoint is refused whatever the request said. A realm that pins neither has
// no audience an SVID or an actor token can be addressed to, and every one
// is refused (STS-AGENT-1045).
//
// THE REALM IS THE AMBIENT ONE. `realm.id`, where it is given, has to be it
// (STS-AGENT-1046): every register read here is the ambient realm's, and a
// proof is never decided in a realm the request did not come to.
//
// CONCURRENT ROTATION. An answer never rests on the index alone, and never
// on two reads that disagree:
//   * the directory's index (`Agents.holders()`) only NOMINATES the agent
//     holding a reference; the agent's own entry decides, read once, and the
//     credential has to be `active` and the agent active or restricted in
//     that one read;
//   * the register's own check runs first (`Agents.workload()` for an SVID,
//     which also asks for a current attestation where the realm requires
//     one; `Agents.resolve()` for a key or a certificate) and the entry is
//     read after it: a credential suspended, revoked
//     or rotated away between the two fails the second, and one activated
//     between them fails the first, so a race refuses and never names the
//     wrong agent. Asked again, it answers from the state that won;
//   * a reference two agents are filed under (a move in flight, or a merge
//     the register has yet to settle) is a refusal, never a guess;
//   * the agents on a host are counted by every binding that is not
//     revoked, whatever its state, so an agent whose credential is half way
//     through a rotation is still one agent, and a suspended second agent
//     still makes the host one of several: otherwise a suspended agent's
//     runtime, which holds the host's client too, could send no proof and
//     be taken for the active one.
//   * an agent that names a host is filed under `host:<id>` by the same
//     index, so one named and its first client issued at once are read
//     together: a host whose only agent is gaining a client of its own is
//     still one of several to the count, and the proof decides.
// Nothing here writes but the actor token's claim, which the store makes
// atomic, so two requests at once cannot disturb each other.
//
// WHAT CANNOT BE READ REFUSES (STS-AGENT-1044), as everywhere in the agent
// registers: a register that throws is never "no agent".
//
// A LIBRARY (rule 3): it registers no route and changes nothing. It requires
// nothing at load beyond `helpers`, `error_codes`, `realms` and
// `instance_slot`; what it reads (`agents.ts`, `agent_hosts.ts`,
// `spiffe/spiffe_ca.ts`, `oauth-oidc/jwt_access_token.ts`, `crypto.js`,
// `config.js`, `used_assertions.js`, `oauth-oidc/mtls.js`) is required when
// first asked, and none of them requires this module, so it closes no cycle
// and its place in the require order is not a place. The token endpoint
// calls `ofRequest()` (`oauth-oidc/oauth2.ts`, `tokenGrant()`), and
// `Agents.agentForOauthClient()` reads `onRequest()`. The tests are
// `tests/agent_proof.js`, `tests/agent_names_host.js` and
// `tests/agent_proof_keys.js`.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import InstanceSlot = require('./instance_slot');

type Json = any;

/** How the agent was told apart. */
type Via = 'jwt-svid' | 'actor-token' | 'mtls' | 'dpop' | 'alone' |
  'own-client';

/** The kinds of proof an agent may give. */
type ProofKind = 'jwt-svid' | 'actor-token' | 'mtls' | 'dpop';

/**
 * A proof an agent gives of itself (the table in the header): `jwt-svid`
 * carries `svid`; `actor-token` carries `token`, and `tokenType` and the
 * `request` it came with where there are; `dpop` carries `proof`, the
 * verified answer of `dpop.ts`'s `verifyProof()`; `mtls` carries the
 * `request` whose connection presented the certificate.
 */
interface AgentProofInput {
  kind: ProofKind;
  svid?: string;
  token?: string;
  tokenType?: string;
  request?: Json;
  proof?: Json;
  [member: string]: unknown;
}

/**
 * The realm a proof is checked in: always the ambient one. `id`, where it is
 * given, has to name it. The SVID's audiences are the realm's configuration
 * (THE VERIFICATION, above), never anything a request carries.
 */
interface ProofRealm {
  id?: string;
  /** How many seconds past its `exp` a protocol with a tolerance of its own
   *  would take a JWT-SVID (KAIF, #3625). Accepted so a caller that names
   *  one is not refused by the type; NOT applied here, because
   *  `spiffe_ca.ts`'s `validateJwtSvid()` holds every JWT-SVID to no leeway
   *  (its comment says why), so an expired SVID is 1035 whatever is given. */
  skewS?: number;
}

/** An agent, told apart. */
interface ProvedAgent {
  ok: true;
  /** The agent, as `urn:uuid:` and its id. */
  agent: string;
  /** The one host it is on here, or '' where `hosts` has several. */
  host: string;
  /** Every host it is on here; for `agentOf()`, the client's one. */
  hosts: string[];
  via: Via;
  /** The id of the agent's credential that told it apart. */
  credential: string;
  /** For a JWT-SVID: the verified SPIFFE ID. */
  spiffeId?: string;
  /**
   * For a JWT-SVID and an actor token: its `exp`, in seconds since the
   * epoch. Nothing issued on the strength of it may outlive it (the KAIF
   * work, #3625).
   */
  expiresAt?: number;
  /**
   * For a key or a certificate: the reference it was matched by, the RFC
   * 9278 thumbprint URI of the key or `certificate-sha256:` and the hex
   * SHA-256 of the certificate's DER, for the door that binds a token to it.
   */
  reference?: string;
}

/** A refusal: the code (recorded, never sent) and a sentence. */
interface ProofRefusal {
  ok: false;
  code: string;
  sentence: string;
  errors: string[];
}

type ProofAnswer = ProvedAgent | ProofRefusal;

/** What a SPIFFE ID was verified to be, or why it was not. */
type Verified = { ok: true, spiffeId: string, expiresAt: number } |
  ProofRefusal;

/** An agent nominated by a reference, read once. */
type Named = { ok: true, agent: string, view: Json, credential: string } |
  ProofRefusal;

/** A proved agent with the entry it was decided on, and the actor token's
 *  claim still to make, neither of them enumerable. */
type Proved = ProvedAgent & { view?: Json, claim?: Json };

/** Where a client's agents are: its host, or the agent whose own client it
 *  is and the hosts that agent names (`placeOf()`). */
interface Place {
  ok: true;
  own: boolean;
  clientId: string;
  hostId: string;
  host: Json | null;
  view: Json | null;
  hosts: string[];
  usable: Json[];
}

/** What a request's proofs make of the client it authenticated as: the
 *  agent, or null where no proof applies to it. */
type RequestAnswer = { ok: true, agent: ProvedAgent | null } | ProofRefusal;

/** The parts of the agent register this module reads. */
interface AgentsReader {
  agentForReference(kind: string, ref: string): Json;
  workload(agentId: string, ref: string): Json;
  one(id: string): Json | null;
  viewOf(held: Json): Json;
  holders(kind: string, ref: string): Json[];
  /** The register's check of a reference against one agent. */
  resolve(form: Json): Json;
  /** The agents that name a host (#3695), from the index. */
  namingHost(hostId: string): Json[];
  Agents: { bundle(raw: string): Json | null };
}

/** The parts of the host register this module reads. */
interface HostsReader {
  hostsOfClient(clientId: unknown): string[];
  hostForClient(clientId: unknown): string;
  /** The hosts whose application registers the client (#3695). */
  applicationHostsOf(clientId: unknown): string[];
  get(id: unknown, counted?: boolean): Json;
  clientIdsOf(host: { application?: string, clientId?: string }): string[];
}

interface ProofDeps {
  log: { debug(message: string): void };
  errorCodes: {
    mark(target: object, code: string): object;
    codeOf(target: unknown): string;
  };
  realms: {
    currentId(): string;
  };
  agents(): AgentsReader;
  hosts(): HostsReader;
  /** `SpiffeCa.validateJwtSvid()`, in the realm named. */
  validateJwtSvid(token: string, audience: string, realmId: string):
    Promise<Json>;
  /**
   * The ambient realm's configured token endpoint and issuer, those that
   * are pinned, for an SVID to be addressed to.
   */
  configuredAudiences(): string[];
  /** The parts of `crypto.js` the key proofs use. */
  crypto(): CryptoReader;
  /** A setting, in the ambient realm. */
  setting(key: string): unknown;
  /** `used_assertions.js`'s `claim()`. */
  claimOnce(opts: Json): Promise<Json>;
  /** `mtls.js`'s `peerCertificate()`: the connection's, or null. */
  peerCertificate(request: Json): Json | null;
  /** Now, in seconds since the epoch. */
  nowS(): number;
  /** The ambient request `app.js` entered, or null outside one. */
  currentRequest(): Json | null;
}

/** The parts of `crypto.js` this module uses. */
interface CryptoReader {
  verifyJwsAsync(token: string, key: Json, opts: Json): Promise<Json>;
  jwsAlgorithmsForKey(key: Json): string[];
  publicKeyFromJwk(jwk: Json): Json;
  publicJwkProblem(jwk: Json): string;
  jwkThumbprint(jwk: Json): string;
  jwkThumbprintUri(jwk: Json): string;
  certificateThumbprint(certificate: Json, opts: Json): string;
  parseCertificate(input: Json): Json;
}

const NOT_VERIFIED = 'The JWT-SVID did not verify.';
const NOT_AGENT = 'The SVID names no active credential of exactly one ' +
  'active agent.';
const NO_HOST_OF_AGENT = 'The agent runs on no agent host here.';
const NOT_CLIENTS = 'The agent has no active binding to the client of the ' +
  'host whose application is this client.';
const SEVERAL = 'Several agents run on this client\'s host, so the agent ' +
  'has to prove itself with a credential of its own.';
const NO_AGENT_HERE = 'No agent runs on a host whose application is this ' +
  'client.';
const ALONE_UNUSABLE = 'The one agent on this client\'s host may not act ' +
  'now: it, or its credential, is not active.';
const OWN_UNUSABLE = 'The agent whose own client this is may not act now: ' +
  'it, or that credential, is not active.';
const BAD_ACTOR_TOKEN = 'The actor_token is not an agent\'s own signed ' +
  'actor token for this realm, current and with its key in its header.';
const NOT_HOLDER = 'The actor_token does not name, as its iss and sub, the ' +
  'agent whose key signed it, or it names another actor.';
const REPLAYED = 'The actor_token has been used already.';
const UNRECORDED = 'Whether the actor_token has been used could not be ' +
  'recorded, so it is refused.';
const NOT_KEY_AGENT = 'The key or certificate names no active credential ' +
  'of exactly one active agent.';
const NO_CERTIFICATE = 'The connection presented no client certificate ' +
  'that is current and not refused on revocation.';
const NOT_DPOP = 'The DPoP proof is not one that was verified for this ' +
  'request with the key it names.';
const MALFORMED = 'Name the client, and give the agent\'s proof as a kind ' +
  'and its credential.';
const UNREADABLE = 'Which agent this is could not be read.';
const NO_AUDIENCE = 'This realm pins neither its public base URL nor its ' +
  'issuer, so no JWT-SVID or actor token can be addressed to it.';
const DISAGREE = 'The request carries proofs of two different agents.';
const OTHER_REALM = 'An agent\'s proof is checked only in the realm the ' +
  'request came to.';

/** RFC 8693's token type of a JWT. */
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

/** Header members that would name a key other than the header's `jwk`. */
const OTHER_KEYS = ['jku', 'x5u', 'x5c'];

/** The longest actor token read: an ML-DSA-87 one with its key in its
 *  header is about 11000 characters. */
const MAX_ACTOR_TOKEN = 32768;

/** An RFC 7638 SHA-256 thumbprint, unpadded base64url. */
const JKT = /^[A-Za-z0-9_-]{43}$/;

/** What each request's proofs made of the clients it authenticated as,
 *  for the life of the request object: never a store, never shared. */
const REQUESTS = new WeakMap<object, { clients: Set<string>,
  answers: Map<string, RequestAnswer> }>();

/** Lifecycles that have ended: an agent in one is on no host. */
const ENDED = ['expired', 'revoked', 'terminated'];

/**
 * Tells an agent apart by a credential of its own, and finds its host.
 */
class AgentProof {
  /**
   * @param deps - the logger, the error codes, the realms and the registers
   */
  constructor(private readonly deps: ProofDeps) {
    deps.log.debug("Entering AgentProof.constructor().");
    deps.log.debug("Leaving AgentProof.constructor().");
  }

  /**
   * The real registers, each required when it is first asked, so loading
   * this module loads none of them.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): ProofDeps {
    helpers.log.debug("Entering AgentProof.defaultDeps().");
    const out: ProofDeps = {
      log: helpers.log,
      errorCodes: errorCodes,
      realms: realms,
      agents: function (): AgentsReader {
        return require('./agents');
      },
      hosts: function (): HostsReader {
        return require('./agent_hosts');
      },
      validateJwtSvid: function (token: string, audience: string,
          realmId: string): Promise<Json> {
        return require('../spiffe/spiffe_ca').validateJwtSvid(token,
          audience, { realm: realmId });
      },
      configuredAudiences: function (): string[] {
        // The pinned base and the realm's prefix, never a request's Host;
        // `issuerFor()` answers a pinned `oauth2.issuer` whatever it is given.
        const pinned = String(helpers.pinnedBaseUrl('oauth-oidc') || '');
        const base = pinned ? pinned + realms.currentPrefix() : '';
        const issuer = String(require('../oauth-oidc/jwt_access_token')
          .issuerFor(base) || '');
        return [base ? base + '/oauth2/token' : '', issuer];
      },
      crypto: function (): CryptoReader {
        return require('./crypto');
      },
      setting: function (key: string): unknown {
        return require('./config').value(key);
      },
      claimOnce: function (opts: Json): Promise<Json> {
        return require('./used_assertions').claim(opts);
      },
      peerCertificate: function (request: Json): Json | null {
        return require('../oauth-oidc/mtls').peerCertificate(request);
      },
      nowS: function (): number {
        return Math.floor(Date.now() / 1000);
      },
      currentRequest: function (): Json | null {
        return require('./jose_certificate_header').currentRequest();
      }
    };
    helpers.log.debug("Leaving AgentProof.defaultDeps().");
    return out;
  }

  /**
   * The agent a JWT-SVID is, and the hosts it runs on. Whatever client sent
   * it is not asked.
   *
   * @param svid - the JWT-SVID
   * @param realm - the realm (`ProofRealm`): the ambient one
   * @returns the agent, its hosts and the SVID's expiry, or a refusal
   */
  async svidAgent(svid: string, realm?: ProofRealm): Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.svidAgent().");
    const found = this.otherRealm(realm) || await this.bySvid(svid);
    // An agent's answer is copied without the entry it was decided on, which
    // stays here; a refusal goes as it is, with its code.
    const out: ProofAnswer = found.ok === true ? Object.assign({}, found)
      : found;
    log.debug("Leaving AgentProof.svidAgent(). " + this.outcome(out));
    return out;
  }

  /**
   * Which agent on the client's host is asking: the one a proof names, or,
   * with no proof, the host's only agent.
   *
   * @param proof - `{ kind, ... }`, or null for none
   * @param client - the client id the request authenticated as
   * @param realm - the realm (`ProofRealm`): the ambient one
   * @returns the agent, the client's host and how it was told apart, or a
   *   refusal
   */
  async agentOf(proof: AgentProofInput | null, client: string,
      realm?: ProofRealm): Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.agentOf().");
    const out = this.otherRealm(realm) ||
      await this.ofClient(proof, client);
    log.debug("Leaving AgentProof.agentOf(). " + this.outcome(out));
    return out;
  }

  // agentOf(), in the ambient realm.
  private async ofClient(proof: AgentProofInput | null, client: string):
      Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.ofClient().");
    const clientId = typeof client === 'string' ? client.trim() : '';
    if (!clientId || (proof !== null && proof !== undefined &&
        (typeof proof !== 'object' || Array.isArray(proof)))) {
      log.debug("Leaving AgentProof.ofClient(). Malformed.");
      return this.refuse('STS-AGENT-1043', MALFORMED);
    }
    let out: ProofAnswer;
    try {
      const at = this.placeOf(clientId);
      if (at.ok !== true) {
        out = at;
      } else if (!proof) {
        out = this.unproved(at);
      } else {
        // Placed against the client's host (or the agent's own client's
        // hosts) below, not against every host.
        const proved = await this.byProof(proof);
        out = proved.ok !== true ? proved : this.place(proved, at);
        if (out.ok === true) {
          out = await this.spent(proved as Proved, out);
        }
      }
    } catch (e) {
      // A register that cannot say is not "no agent": refused.
      log.debug("Caught in AgentProof.ofClient(): " +
        ((e && (e as Error).message) || e));
      out = this.refuse('STS-AGENT-1044', UNREADABLE);
    }
    log.debug("Leaving AgentProof.ofClient().");
    return out;
  }

  /**
   * Where the agents a client may stand for are: the host whose
   * application registers it, or, for a client no host's application
   * registers, THE AGENT WHOSE OWN OAUTH CLIENT IT IS (#3695), on the hosts
   * it names. That client is the agent's alone, an application of its own
   * which no host names; an agent that names no host is on none here, as an
   * agent was before.
   *
   * @param clientId - the client the request authenticated as
   * @returns the place, or a refusal
   * @throws where a register cannot say
   */
  private placeOf(clientId: string): Place | ProofRefusal {
    const { log } = this.deps;
    log.debug("Entering AgentProof.placeOf().");
    if (this.deps.hosts().applicationHostsOf(clientId).length) {
      const hostId = String(this.deps.hosts().hostForClient(clientId) || '');
      const place: Place = { ok: true, own: false, clientId: clientId,
        hostId: hostId, host: hostId ? this.liveHost(hostId) : null,
        view: null, hosts: [], usable: [] };
      log.debug("Leaving AgentProof.placeOf(). The host's.");
      return place;
    }
    const agents = this.deps.agents();
    const held = agents.holders('oauth-client', clientId).filter(
      (one: Json): boolean => {
        if (!agents.Agents.bundle(one.records)) {
          throw new Error('the credentials of an agent could not be read');
        }
        return ENDED.indexOf(String(agents.viewOf(one).effectiveLifecycle)) <
          0;
      });
    if (held.length > 1) {
      log.debug("Leaving AgentProof.placeOf(). Several.");
      return this.refuse('STS-AGENT-1039', SEVERAL);
    }
    const view = held.length ? agents.viewOf(held[0]) : null;
    const hosts = view ? ((view.host || []) as string[]).filter((id) =>
      !!this.liveHost(String(id))) : [];
    if (!view || !hosts.length) {
      log.debug("Leaving AgentProof.placeOf(). On no host.");
      return this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
    }
    const usable = (view.credentials as Json[]).filter((one: Json) =>
      one.kind === 'oauth-client' && one.ref === clientId &&
      one.usable === true);
    log.debug("Leaving AgentProof.placeOf(). Its own client.");
    return { ok: true, own: true, clientId: clientId, hostId: '',
             host: null, view: view, hosts: hosts, usable: usable };
  }

  /**
   * The agent a client is with NO proof: the one on its host (`alone`), or
   * the agent whose own client it is (`own-client`) while that credential
   * is usable.
   *
   * @param at - `placeOf()`'s answer
   * @returns the agent, or a refusal
   * @throws where a register cannot say
   */
  private unproved(at: Place): ProofAnswer {
    const { log } = this.deps;
    log.debug("Entering AgentProof.unproved().");
    let out: ProofAnswer;
    if (at.own) {
      out = !at.usable.length ? this.refuse('STS-AGENT-1061', OWN_UNUSABLE)
        : { ok: true, agent: 'urn:uuid:' + String(at.view.id),
            host: at.hosts.length === 1 ? at.hosts[0] : '',
            hosts: at.hosts.slice(), via: 'own-client',
            credential: String(at.usable[0].id) };
    } else {
      out = at.host ? this.alone(at.hostId, at.host) :
        this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
    }
    log.debug("Leaving AgentProof.unproved().");
    return out;
  }

  /**
   * A proved agent placed: on the client's host by an ACTIVE binding of
   * this agent to one of the host's client ids, read from the one entry the
   * proof was decided on (the same rule as the count with no proof); or, for
   * an agent's own client, the same agent, its client usable. Nothing is
   * claimed here.
   *
   * @param proved - `byProof()`'s agent
   * @param at - `placeOf()`'s answer
   * @returns the agent on the place, or a refusal
   * @throws where a register cannot say
   */
  private place(proved: Proved, at: Place): ProofAnswer {
    const { log } = this.deps;
    log.debug("Entering AgentProof.place().");
    let out: ProofAnswer;
    if (at.own) {
      out = proved.agent !== 'urn:uuid:' + String(at.view.id) ||
        !at.usable.length ? this.refuse('STS-AGENT-1038', NOT_CLIENTS)
        : this.answerOn(proved, at.hosts);
    } else {
      out = !at.host ? this.refuse('STS-AGENT-1040', NO_AGENT_HERE)
        : !proved.view || !this.bindingsTo(proved.view, at.host)
          .some((one: Json) => one.usable === true)
          ? this.refuse('STS-AGENT-1038', NOT_CLIENTS)
          : this.answer(proved, at.hostId);
    }
    log.debug("Leaving AgentProof.place(). " + this.outcome(out));
    return out;
  }

  /**
   * Whether a JWT is this service's agent actor token by its shape, read
   * without verifying: a `jwk` in its header, and `iss` and `sub` one
   * `urn:uuid:`. It only chooses the path; `agentOf()` decides.
   *
   * @param token - the actor token
   * @returns true where it claims to be one
   */
  static isActorToken(token: string): boolean {
    helpers.log.debug("Entering AgentProof.isActorToken().");
    let out = false;
    try {
      const parts = String(token || '').split('.');
      const header = parts.length === 3 ? helpers.jsonFromB64u(parts[0])
        : null;
      const claims = header ? helpers.jsonFromB64u(parts[1]) : null;
      out = !!header && typeof header === 'object' && !!header.jwk &&
        typeof header.jwk === 'object' && !!claims &&
        typeof claims.sub === 'string' && /^urn:uuid:/i.test(claims.sub) &&
        typeof claims.iss === 'string' &&
        claims.iss.toLowerCase() === claims.sub.toLowerCase();
    } catch (e) {
      helpers.log.debug("Caught in AgentProof.isActorToken(): " +
        ((e && (e as Error).message) || e));
      out = false;
    }
    helpers.log.debug("Leaving AgentProof.isActorToken(). " + out);
    return out;
  }

  /**
   * THE DOORS (#3597): a door says which client the ambient request
   * authenticated as, so that the proofs the request itself carries (THE
   * REQUEST'S OWN PROOFS, in the header) say which of that client's agents
   * is asking wherever `Agents.agentForOauthClient()` is asked about it.
   * No other client is touched by them.
   *
   * @param clientId - the client the door authenticated
   */
  authenticated(clientId: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentProof.authenticated().");
    const req = this.deps.currentRequest();
    const id = String(clientId || '').trim();
    if (req && typeof req === 'object' && id) {
      this.seen(req).clients.add(id);
    }
    log.debug("Leaving AgentProof.authenticated().");
  }

  /**
   * The token endpoint's question for a request (#3597): the client it
   * authenticated as, its own proofs (a verified DPoP proof, `dpopProof` on
   * the request, and a certificate on the connection) and those the door
   * hands in (an actor token, a JWT-SVID). A key or certificate that is no
   * agent's credential is the client's own and proves nothing; any other
   * proof given has to name, and place, ONE agent, and two naming different
   * agents are refused. An actor token is spent only once the rest agrees.
   * The answer is kept for the request, for `onRequest()`.
   *
   * @param input - `client`, `request` and the door's `proofs`
   * @returns the agent, null for none, or a refusal
   */
  async ofRequest(input: { client: string, request: Json,
      proofs?: AgentProofInput[] }): Promise<RequestAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.ofRequest().");
    const req = input && input.request;
    const clientId = String((input && input.client) || '').trim();
    const none: RequestAnswer = { ok: true, agent: null };
    if (!req || typeof req !== 'object' || !clientId) {
      log.debug("Leaving AgentProof.ofRequest(). No client.");
      return none;
    }
    const seen = this.seen(req);
    seen.clients.add(clientId);
    let out: RequestAnswer = none;
    try {
      const given: Array<Proved | ProofRefusal> = [];
      for (const proof of (input.proofs || [])) {
        given.push(await this.byProof(proof));
      }
      const decided = this.decided(clientId,
        given.concat(this.requestProofs(req)));
      out = decided.ok !== true ? decided : !decided.proved.length ? none
        : { ok: true, agent: decided.answer };
      for (const one of (decided.ok === true ? decided.proved : [])) {
        if (out.ok === true && out.agent) {
          const spent = await this.spent(one, out.agent);
          out = spent.ok === true ? out : spent;
        }
      }
    } catch (e) {
      log.debug("Caught in AgentProof.ofRequest(): " +
        ((e && (e as Error).message) || e));
      out = this.refuse('STS-AGENT-1044', UNREADABLE);
    }
    seen.answers.set(clientId, out);
    log.debug("Leaving AgentProof.ofRequest(). " +
      (out.ok === true ? (out.agent ? out.agent.via : 'none') : out.code));
    return out;
  }

  /**
   * What the ambient request's proofs make of the client it authenticated
   * as, for `Agents.agentForOauthClient()`: null where the request did not
   * authenticate as this client or no proof applies to it, so the register
   * answers as it always did. Synchronous: only the request's own proofs,
   * which claim nothing, are read here; the token endpoint's actor token
   * was decided by `ofRequest()`, and is kept.
   *
   * @param clientId - the client asked about
   * @returns the request's answer, or null
   */
  onRequest(clientId: string): RequestAnswer | null {
    const { log } = this.deps;
    log.debug("Entering AgentProof.onRequest().");
    const req = this.deps.currentRequest();
    const id = String(clientId || '').trim();
    const seen = req && typeof req === 'object' ? REQUESTS.get(req) : null;
    if (!seen || !id || !seen.clients.has(id)) {
      log.debug("Leaving AgentProof.onRequest(). Not this request's.");
      return null;
    }
    let out = seen.answers.get(id) || null;
    if (!out) {
      // Asked once per client per request, so it cannot ask itself again.
      seen.answers.set(id, { ok: true, agent: null });
      try {
        const decided = this.decided(id, this.requestProofs(req));
        out = decided.ok !== true ? decided : { ok: true,
          agent: decided.proved.length ? decided.answer : null };
      } catch (e) {
        log.debug("Caught in AgentProof.onRequest(): " +
          ((e && (e as Error).message) || e));
        out = this.refuse('STS-AGENT-1044', UNREADABLE);
      }
      seen.answers.set(id, out);
    }
    log.debug("Leaving AgentProof.onRequest().");
    return out.ok === true && !out.agent ? null : out;
  }

  // This request's record, made on first use.
  private seen(req: object): { clients: Set<string>,
      answers: Map<string, RequestAnswer> } {
    this.deps.log.debug("Entering AgentProof.seen().");
    let out = REQUESTS.get(req);
    if (!out) {
      out = { clients: new Set<string>(), answers: new Map() };
      REQUESTS.set(req, out);
    }
    this.deps.log.debug("Leaving AgentProof.seen().");
    return out;
  }

  /**
   * THE REQUEST'S OWN PROOFS: the DPoP proof the door verified for it
   * (`req.stsDpopProof`, never verified again) and the certificate its
   * connection presented, each only where its key or certificate is filed
   * as some agent's credential. A key or certificate nobody recorded is the
   * client's own, not an agent's, and proves nothing.
   *
   * @param req - the request
   * @returns each proof, verified and named but not placed
   * @throws where a register cannot say
   */
  private requestProofs(req: Json): Array<Proved | ProofRefusal> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.requestProofs().");
    const crypto = this.deps.crypto();
    const out: Array<Proved | ProofRefusal> = [];
    const dpop = req.stsDpopProof;
    if (dpop && dpop.ok === true && !crypto.publicJwkProblem(dpop.jwk) &&
        this.filed('public-key', crypto.jwkThumbprintUri(dpop.jwk))) {
      out.push(this.byDpopKey({ kind: 'dpop', proof: dpop }));
    }
    const peer = this.deps.peerCertificate(req);
    if (peer && peer.raw && this.filed('certificate', 'certificate-sha256:' +
        crypto.certificateThumbprint(peer.raw, { format: 'hex' }))) {
      out.push(this.byCertificate({ kind: 'mtls', request: req }));
    }
    log.debug("Leaving AgentProof.requestProofs(). " + out.length);
    return out;
  }

  // Whether the index files a reference under any agent (or under several,
  // which `byReference()` then refuses).
  private filed(kind: string, ref: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentProof.filed(). " + kind);
    const found = this.deps.agents().agentForReference(kind, ref);
    const out = !!found && (found.ok !== true || !!found.agentId);
    log.debug("Leaving AgentProof.filed(). " + out);
    return out;
  }

  /**
   * Every proof placed on the client, and one agent for all of them: the
   * first refusal, or STS-AGENT-1087 where two name different agents. Two
   * naming the same agent are that agent. Nothing is claimed.
   *
   * @param clientId - the client
   * @param given - the proofs, verified and named
   * @returns the agent and the proofs that placed it, or a refusal
   * @throws where a register cannot say
   */
  private decided(clientId: string, given: Array<Proved | ProofRefusal>):
      { ok: true, answer: ProvedAgent | null, proved: Proved[] } |
      ProofRefusal {
    const { log } = this.deps;
    log.debug("Entering AgentProof.decided(). " + given.length);
    if (!given.length) {
      log.debug("Leaving AgentProof.decided(). No proof.");
      return { ok: true, answer: null, proved: [] };
    }
    const at = this.placeOf(clientId);
    if (at.ok !== true) {
      // A client no agent is on stays an ordinary one whatever it carries:
      // an agent's key or token proves nothing about it, and the door goes
      // on as it always did.
      const out = at.code === 'STS-AGENT-1040'
        ? { ok: true as const, answer: null, proved: [] } : at;
      log.debug("Leaving AgentProof.decided(). No place.");
      return out;
    }
    let answer: ProvedAgent | null = null;
    const proved: Proved[] = [];
    for (const one of given) {
      const placed = one.ok !== true ? one : this.place(one, at);
      if (placed.ok !== true) {
        log.debug("Leaving AgentProof.decided(). Refused.");
        return placed;
      }
      if (answer && answer.agent.toLowerCase() !==
          placed.agent.toLowerCase()) {
        log.debug("Leaving AgentProof.decided(). Two agents.");
        return this.refuse('STS-AGENT-1087', DISAGREE);
      }
      answer = answer || placed;
      proved.push(one as Proved);
    }
    log.debug("Leaving AgentProof.decided(). " + (answer && answer.via));
    return { ok: true, answer: answer, proved: proved };
  }

  // A proved agent on the hosts it names: the answer without its entry.
  private answerOn(proved: ProvedAgent & { view?: Json }, hosts: string[]):
      ProvedAgent {
    const { log } = this.deps;
    log.debug("Entering AgentProof.answerOn().");
    const out: ProvedAgent = Object.assign({}, proved,
      { host: hosts.length === 1 ? hosts[0] : '', hosts: hosts.slice() });
    delete (out as Json).view;
    log.debug("Leaving AgentProof.answerOn().");
    return out;
  }

  // What `agentOf()` answers for a proved agent on the client's host: the
  // answer without the entry it was read from.
  private answer(proved: ProvedAgent & { view?: Json }, hostId: string):
      ProvedAgent {
    const { log } = this.deps;
    log.debug("Entering AgentProof.answer().");
    const out: ProvedAgent = Object.assign({}, proved,
      { host: hostId, hosts: [hostId] });
    delete (out as Json).view;
    log.debug("Leaving AgentProof.answer().");
    return out;
  }

  // svidAgent(), in the ambient realm: verified, then named, then placed
  // (`placed`: an agent on no host is 1037; `ofClient()` places it against
  // the client's host itself). The answer carries the entry it was decided
  // on as `view`, for `ofClient()`; `svidAgent()` takes it off.
  private async bySvid(svid: string, placed: boolean = true):
      Promise<(ProvedAgent & { view?: Json }) | ProofRefusal> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.bySvid().");
    let out: (ProvedAgent & { view?: Json }) | ProofRefusal;
    try {
      const verified = await this.verified(svid);
      if (verified.ok !== true) {
        log.debug("Leaving AgentProof.bySvid(). Not verified.");
        return verified;
      }
      const named = this.bySpiffeId(verified.spiffeId);
      if (named.ok !== true) {
        log.debug("Leaving AgentProof.bySvid(). No agent.");
        return named;
      }
      const hosts = this.hostsOfAgent(named.view);
      out = placed && !hosts.length
        ? this.refuse('STS-AGENT-1037', NO_HOST_OF_AGENT)
        : { ok: true, agent: named.agent,
            host: hosts.length === 1 ? hosts[0] : '', hosts: hosts,
            via: 'jwt-svid', credential: named.credential,
            spiffeId: verified.spiffeId, expiresAt: verified.expiresAt };
      if (out.ok === true) {
        Object.defineProperty(out, 'view', { value: named.view,
          enumerable: false });
      }
    } catch (e) {
      // The register, a host or the trust domain could not be asked.
      log.debug("Caught in AgentProof.bySvid(): " +
        ((e && (e as Error).message) || e));
      out = this.refuse('STS-AGENT-1044', UNREADABLE);
    }
    log.debug("Leaving AgentProof.bySvid().");
    return out;
  }

  // One proof of any kind, verified and named, not yet placed: the entry it
  // was decided on goes with it as `view`, and an actor token's claim still
  // to make as `claim`, neither enumerable. An unknown kind is 1043.
  private async byProof(proof: AgentProofInput): Promise<Proved |
      ProofRefusal> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.byProof(). " + proof.kind);
    let out: Proved | ProofRefusal;
    try {
      switch (proof.kind) {
        case 'jwt-svid':
          out = await this.bySvid(String(proof.svid || ''), false);
          break;
        case 'actor-token':
          out = await this.byActorToken(proof);
          break;
        case 'mtls':
          out = this.byCertificate(proof);
          break;
        case 'dpop':
          out = this.byDpopKey(proof);
          break;
        default:
          out = this.refuse('STS-AGENT-1043', MALFORMED);
      }
    } catch (e) {
      // A register, the history or a key could not be asked.
      log.debug("Caught in AgentProof.byProof(): " +
        ((e && (e as Error).message) || e));
      out = this.refuse('STS-AGENT-1044', UNREADABLE);
    }
    log.debug("Leaving AgentProof.byProof(). " + this.outcome(out));
    return out;
  }

  // The proved agent with its entry and its claim kept off the copy, as for
  // an SVID.
  private proved(named: Named & { ok: true }, via: Via, reference: string,
      extra?: Json, claim?: Json): Proved {
    const { log } = this.deps;
    log.debug("Entering AgentProof.proved(). " + via);
    const out: Proved = Object.assign({ ok: true as const,
      agent: named.agent, host: '', hosts: [] as string[], via: via,
      credential: named.credential, reference: reference }, extra || {});
    Object.defineProperty(out, 'view', { value: named.view,
      enumerable: false });
    if (claim) {
      Object.defineProperty(out, 'claim', { value: claim,
        enumerable: false });
    }
    log.debug("Leaving AgentProof.proved().");
    return out;
  }

  /**
   * An actor token the agent signed with its own key (the profile in the
   * header). Every check of the token, and the agent it names, before
   * anything is claimed.
   *
   * @param proof - `token`, and `tokenType` and `request` where given
   * @returns the agent, with the claim of its `jti` still to make, or a
   *   refusal
   * @throws where a register cannot say
   */
  private async byActorToken(proof: AgentProofInput): Promise<Proved |
      ProofRefusal> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.byActorToken().");
    const crypto = this.deps.crypto();
    const bad = (why: string): ProofRefusal => {
      log.debug("Leaving AgentProof.byActorToken(). " + why);
      return this.refuse('STS-AGENT-1080', BAD_ACTOR_TOKEN);
    };
    const token = typeof proof.token === 'string' ? proof.token : '';
    if (proof.tokenType !== undefined && proof.tokenType !== JWT_TYPE) {
      return bad('Not a JWT token type.');
    }
    const parts = token.length > MAX_ACTOR_TOKEN ? [] : token.split('.');
    if (parts.length !== 3 || parts.some((one) => !one)) {
      return bad('Not a compact JWS.');
    }
    let header: Json = null;
    let peeked: Json = null;
    try {
      header = helpers.jsonFromB64u(parts[0]);
      peeked = helpers.jsonFromB64u(parts[1]);
    } catch (e) {
      log.debug("Caught in AgentProof.byActorToken(): " +
        ((e && (e as Error).message) || e));
      header = null;
    }
    if (!header || typeof header !== 'object' || Array.isArray(header) ||
        !peeked || typeof peeked !== 'object' || Array.isArray(peeked)) {
      return bad('Unreadable.');
    }
    const jwk = header.jwk;
    if (crypto.publicJwkProblem(jwk)) {
      return bad('No public key in its header.');
    }
    if (header.typ !== undefined &&
        String(header.typ).toUpperCase() !== 'JWT') {
      return bad('Another typed JWT.');
    }
    if (OTHER_KEYS.some((one) => header[one] !== undefined)) {
      return bad('Another key named.');
    }
    const alg = typeof header.alg === 'string' ? header.alg : '';
    if (!alg || crypto.jwsAlgorithmsForKey(jwk).indexOf(alg) < 0 ||
        (jwk.alg !== undefined && jwk.alg !== alg)) {
      return bad('An algorithm the key does not allow.');
    }
    const all = this.deps.configuredAudiences().map(String);
    const audiences = all.filter((one, i) => !!one && all.indexOf(one) === i);
    if (!audiences.length) {
      log.debug("Leaving AgentProof.byActorToken(). No audience.");
      return this.refuse('STS-AGENT-1045', NO_AUDIENCE);
    }
    let claims: Json = null;
    try {
      // No leeway on `exp` or `nbf`: the header says why. A post-quantum
      // key is verified as its JWK; any other as the key node reads it as,
      // which is what the library path of `verifyJws()` takes.
      const key = jwk.kty === 'AKP' ? jwk : crypto.publicKeyFromJwk(jwk);
      claims = await crypto.verifyJwsAsync(token, key, { algorithms: [alg],
        audience: audiences, clockTolerance: 0 });
    } catch (e) {
      log.debug("Caught in AgentProof.byActorToken(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    if (!claims) {
      return bad('Did not verify.');
    }
    const now = this.deps.nowS();
    const skew = Number(this.deps.setting('oauth2.clockSkewS')) || 0;
    const cap = Number(this.deps.setting('oauth2.jwtBearerMaxLifetimeS'));
    const exp = claims.exp;
    const iat = claims.iat;
    if (typeof exp !== 'number' || !Number.isFinite(exp) || now >= exp) {
      return bad('No exp, or expired.');
    }
    if (typeof iat !== 'number' || !Number.isFinite(iat) ||
        iat > now + skew) {
      return bad('No iat, or one in the future.');
    }
    if (Number.isFinite(cap) && cap > 0 && exp - Math.min(iat, now) > cap) {
      return bad('Lives too long.');
    }
    const jti = typeof claims.jti === 'string' ? claims.jti : '';
    if (!jti || jti.length > 256) {
      return bad('No jti.');
    }
    const named = this.byReference('public-key',
      crypto.jwkThumbprintUri(jwk));
    if (named.ok !== true) {
      log.debug("Leaving AgentProof.byActorToken(). No agent.");
      return named;
    }
    const sub = typeof claims.sub === 'string' ? claims.sub.toLowerCase() : '';
    if (claims.act !== undefined || sub !== named.agent.toLowerCase() ||
        typeof claims.iss !== 'string' ||
        claims.iss.toLowerCase() !== sub) {
      log.debug("Leaving AgentProof.byActorToken(). Not its holder.");
      return this.refuse('STS-AGENT-1081', NOT_HOLDER);
    }
    const out = this.proved(named, 'actor-token',
      crypto.jwkThumbprintUri(jwk), { expiresAt: exp },
      { format: 'jwt', use: 'token-exchange', issuer: named.agent,
        identifier: jti, subject: named.agent, expiresAt: exp * 1000,
        request: proof.request || undefined });
    log.debug("Leaving AgentProof.byActorToken().");
    return out;
  }

  /**
   * The agent whose own key a DPoP proof was made with: the door's verified
   * answer for this request, whose `jwk` thumbprints to its `jkt`.
   *
   * @param proof - `proof`, `dpop.ts`'s `verifyProof()` answer
   * @returns the agent, or a refusal
   * @throws where a register cannot say
   */
  private byDpopKey(proof: AgentProofInput): Proved | ProofRefusal {
    const { log } = this.deps;
    log.debug("Entering AgentProof.byDpopKey().");
    const crypto = this.deps.crypto();
    const given: Json = proof.proof;
    const jkt = given && typeof given.jkt === 'string' ? given.jkt : '';
    let matches = false;
    if (given && given.ok === true && JKT.test(jkt) &&
        !crypto.publicJwkProblem(given.jwk)) {
      matches = crypto.jwkThumbprint(given.jwk) === jkt;
    }
    if (!matches) {
      log.debug("Leaving AgentProof.byDpopKey(). Not a verified proof.");
      return this.refuse('STS-AGENT-1086', NOT_DPOP);
    }
    const reference = crypto.jwkThumbprintUri(given.jwk);
    const named = this.byReference('public-key', reference);
    const out = named.ok !== true ? named
      : this.proved(named, 'dpop', reference);
    log.debug("Leaving AgentProof.byDpopKey().");
    return out;
  }

  /**
   * The agent whose own certificate the connection presented: current, not
   * refused on revocation, and recorded by its fingerprint.
   *
   * @param proof - `request`, the request whose connection it is
   * @returns the agent, or a refusal
   * @throws where a register cannot say
   */
  private byCertificate(proof: AgentProofInput): Proved | ProofRefusal {
    const { log } = this.deps;
    log.debug("Entering AgentProof.byCertificate().");
    const crypto = this.deps.crypto();
    const request = proof.request;
    const peer = request ? this.deps.peerCertificate(request) : null;
    const verdict = request ? request.certificateRevocation : null;
    let current = false;
    if (peer && peer.raw && !(verdict && verdict.refused === true)) {
      try {
        const parsed = crypto.parseCertificate(peer.raw);
        const from = Date.parse(String(parsed.validFrom));
        const to = Date.parse(String(parsed.validTo));
        const now = this.deps.nowS() * 1000;
        current = Number.isFinite(from) && Number.isFinite(to) &&
          from <= now && now <= to;
      } catch (e) {
        log.debug("Caught in AgentProof.byCertificate(): " +
          ((e && (e as Error).message) || e));
        current = false;
      }
    }
    if (!current) {
      log.debug("Leaving AgentProof.byCertificate(). None current.");
      return this.refuse('STS-AGENT-1085', NO_CERTIFICATE);
    }
    const reference = 'certificate-sha256:' +
      crypto.certificateThumbprint(peer.raw, { format: 'hex' });
    const named = this.byReference('certificate', reference);
    const out = named.ok !== true ? named
      : this.proved(named, 'mtls', reference);
    log.debug("Leaving AgentProof.byCertificate().");
    return out;
  }

  /**
   * The one agent whose ACTIVE credential of this kind is this reference,
   * read once after the register's own check (CONCURRENT ROTATION, above):
   * the index nominates, `Agents.resolve()` checks it is that agent's and
   * nobody else's, and the entry read after it has to hold the same
   * credential, active and usable.
   *
   * @param kind - `public-key` or `certificate`
   * @param ref - the reference
   * @returns the agent's urn, its view and the credential, or a refusal
   * @throws where the register cannot say
   */
  private byReference(kind: string, ref: string): Named {
    const { log } = this.deps;
    log.debug("Entering AgentProof.byReference(). " + kind);
    const agents = this.deps.agents();
    const found = agents.agentForReference(kind, ref);
    const urn = found && found.ok === true ? String(found.agentId || '') : '';
    const id = urn.replace(/^urn:uuid:/i, '');
    if (!id) {
      log.debug("Leaving AgentProof.byReference(). Nominated nobody.");
      return this.refuse('STS-AGENT-1084', NOT_KEY_AGENT);
    }
    const checked = agents.resolve({ kind: kind, ref: ref, id: id });
    const passed = checked && checked.ok === true && checked.agent
      ? ((checked.agent.credentials || []) as Json[]).filter((one: Json) =>
        one.kind === kind && one.ref === ref && one.usable === true)[0]
      : null;
    if (!passed) {
      log.debug("Leaving AgentProof.byReference(). Not usable.");
      return this.refuse('STS-AGENT-1084', NOT_KEY_AGENT);
    }
    const held = agents.one(id);
    const view = held && agents.Agents.bundle(held.records)
      ? agents.viewOf(held) : null;
    const credential = view ? (view.credentials as Json[]).filter(
      (one: Json): boolean => one.kind === kind && one.ref === ref &&
        one.status === 'active' && one.usable === true)[0] : null;
    if (!credential || String(credential.id) !== String(passed.id)) {
      log.debug("Leaving AgentProof.byReference(). Changed since.");
      return this.refuse('STS-AGENT-1084', NOT_KEY_AGENT);
    }
    log.debug("Leaving AgentProof.byReference().");
    return { ok: true, agent: 'urn:uuid:' + id, view: view,
             credential: String(credential.id) };
  }

  /**
   * The last step of a placed proof: an actor token's `jti` claimed once in
   * the used-assertion history (AN ACTOR TOKEN IS SPENT ONCE, above). Any
   * other proof has nothing to claim and is answered as it is.
   *
   * @param proved - the proof, with its `claim` where it has one
   * @param answer - what to answer once it is claimed
   * @returns the answer, or the refusal
   */
  private async spent(proved: Proved, answer: ProvedAgent):
      Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.spent().");
    if (!proved.claim) {
      log.debug("Leaving AgentProof.spent(). Nothing to claim.");
      return answer;
    }
    let got: Json = null;
    try {
      got = await this.deps.claimOnce(proved.claim);
    } catch (e) {
      log.debug("Caught in AgentProof.spent(): " +
        ((e && (e as Error).message) || e));
      got = null;
    }
    const out: ProofAnswer = got && got.ok === true ? answer
      : got && got.reason === 'replay'
        ? this.refuse('STS-AGENT-1082', REPLAYED)
        : this.refuse('STS-AGENT-1083', UNRECORDED);
    log.debug("Leaving AgentProof.spent(). " + this.outcome(out));
    return out;
  }

  /**
   * The SPIFFE ID a JWT-SVID verifies to, against any one of the realm's
   * configured audiences, and its `exp`.
   *
   * @param svid - the JWT-SVID
   * @returns the SPIFFE ID and the expiry in seconds, or a refusal
   */
  private async verified(svid: string): Promise<Verified> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.verified().");
    const all = this.deps.configuredAudiences().map(String);
    const audiences = all.filter((one, i) => !!one && all.indexOf(one) === i);
    if (!audiences.length) {
      log.debug("Leaving AgentProof.verified(). No audience.");
      return this.refuse('STS-AGENT-1045', NO_AUDIENCE);
    }
    const realmId = String(this.deps.realms.currentId() || '');
    let checked: Json = null;
    for (const audience of audiences) {
      if (!svid) {
        break;
      }
      checked = await this.deps.validateJwtSvid(svid, audience, realmId);
      if (checked && checked.ok === true) {
        break;
      }
    }
    const exp = checked && checked.ok === true && checked.claims
      ? Number(checked.claims.exp) : NaN;
    if (!checked || checked.ok !== true || !checked.spiffeId ||
        !Number.isFinite(exp)) {
      log.debug("Leaving AgentProof.verified(). " +
        ((checked && checked.errorCode) || 'Not checked.'));
      return this.refuse('STS-AGENT-1035', NOT_VERIFIED);
    }
    log.debug("Leaving AgentProof.verified().");
    return { ok: true, spiffeId: String(checked.spiffeId), expiresAt: exp };
  }

  /**
   * The one agent whose ACTIVE credential this SPIFFE ID is, read once
   * after the register's own check (see CONCURRENT ROTATION above).
   *
   * @param spiffeId - the verified SPIFFE ID
   * @returns the agent's urn, its view and the credential, or a refusal
   * @throws where the register cannot say
   */
  private bySpiffeId(spiffeId: string): Named {
    const { log } = this.deps;
    log.debug("Entering AgentProof.bySpiffeId().");
    const agents = this.deps.agents();
    // The index nominates; a reference two agents are filed under, or only
    // a revoked one, is ok: false, and none is an empty id.
    const found = agents.agentForReference('spiffe', spiffeId);
    const urn = found && found.ok === true ? String(found.agentId || '') : '';
    const id = urn.replace(/^urn:uuid:/i, '');
    if (!id) {
      log.debug("Leaving AgentProof.bySpiffeId(). Nominated nobody.");
      return this.refuse('STS-AGENT-1036', NOT_AGENT);
    }
    // The register's check: an active credential of this agent and of no
    // other, an agent that may act, and an attestation where one is asked.
    const bound = agents.workload(urn, spiffeId);
    if (!bound || bound.ok !== true) {
      log.debug("Leaving AgentProof.bySpiffeId(). Not usable.");
      return this.refuse('STS-AGENT-1036', NOT_AGENT);
    }
    // And the entry, once, which everything after this reads. The credential
    // it holds has to be the one the check passed: a rotation between the two
    // reads leaves another, and is refused.
    const held = agents.one(id);
    const view = held && agents.Agents.bundle(held.records)
      ? agents.viewOf(held) : null;
    const credential = view ? (view.credentials as Json[]).filter(
      (one: Json): boolean => one.kind === 'spiffe' && one.ref === spiffeId &&
        one.status === 'active' && one.usable === true)[0] : null;
    if (!credential || String(credential.id) !== String(bound.credential)) {
      log.debug("Leaving AgentProof.bySpiffeId(). Changed since.");
      return this.refuse('STS-AGENT-1036', NOT_AGENT);
    }
    log.debug("Leaving AgentProof.bySpiffeId().");
    return { ok: true, agent: 'urn:uuid:' + id, view: view,
             credential: String(credential.id) };
  }

  /**
   * An agent's bindings to a host's client, the one rule (ONE RULE, above):
   * its OAuth client credentials, short of revoked, whose client id the
   * host's application registers; or, for an agent that names the host and
   * has no client of its own (#3695), the host's application standing in,
   * as one active binding (`host:` and the host's id) as usable as the
   * agent is.
   *
   * @param view - the agent, as `Agents.viewOf()` gives it
   * @param host - the host's view
   * @returns the bindings, each with the register's `usable`
   */
  private bindingsTo(view: Json, host: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentProof.bindingsTo().");
    const clientIds = this.deps.hosts().clientIdsOf(host);
    const credentials: Json[] = (view && view.credentials) || [];
    const out = credentials.filter(
      (one: Json) => one.kind === 'oauth-client' &&
        one.status !== 'revoked' && clientIds.indexOf(String(one.ref)) >= 0);
    const named = !!view && Array.isArray(view.host) &&
      view.host.indexOf(String(host.id)) >= 0;
    const ownless = !credentials.some((one: Json) =>
      one.kind === 'oauth-client' || one.kind === 'workload');
    if (named && ownless && clientIds.length) {
      out.push({ id: 'host:' + String(host.id), kind: 'oauth-client',
        ref: clientIds[0], status: 'active', inherited: true,
        usable: ['active', 'restricted']
          .indexOf(String(view.effectiveLifecycle)) >= 0 });
    }
    log.debug("Leaving AgentProof.bindingsTo(). " + out.length);
    return out;
  }

  /**
   * The hosts an agent's ACTIVE bindings reach, and those it names (#3695).
   * A host the register no longer returns, or whose application registers
   * no client id, is not one: a host deleted since the index was written
   * runs nothing.
   *
   * @param view - the agent, as `Agents.viewOf()` gives it
   * @returns the host ids, each once
   * @throws where a register cannot say
   */
  private hostsOfAgent(view: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentProof.hostsOfAgent().");
    const hosts = this.deps.hosts();
    const at: string[] = [];
    (view.credentials as Json[]).forEach((one: Json): void => {
      if (one.kind === 'oauth-client' && one.status === 'active') {
        at.push(...hosts.applicationHostsOf(String(one.ref)));
      }
    });
    const named = Array.isArray(view.host) ? view.host.map(String) : [];
    const out = at.concat(named).filter((id, i, all) => {
      if (!id || all.indexOf(id) !== i) {
        return false;
      }
      const host = this.liveHost(id);
      return !!host && (named.indexOf(id) >= 0 || this.bindingsTo(view, host)
        .some((one: Json) => one.status === 'active'));
    });
    log.debug("Leaving AgentProof.hostsOfAgent(). " + out.length);
    return out;
  }

  // A host that is there and names an application with a client id, as its
  // view; null otherwise.
  private liveHost(id: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentProof.liveHost().");
    const hosts = this.deps.hosts();
    const got = hosts.get(id, false);
    const host = got && got.ok === true && got.host ? got.host : null;
    const out = host && hosts.clientIdsOf(host).length ? host : null;
    log.debug("Leaving AgentProof.liveHost(). " + !!out);
    return out;
  }

  /**
   * Every agent the host's client may stand for, by the one rule: bound to
   * one of its client ids, or naming the host with no client of its own
   * (#3695), read off the index; whatever the state of the binding short of
   * revoked and of the agent short of ended (see CONCURRENT ROTATION above),
   * and for each its bindings. An agent with an application of its own that
   * names the host has no binding to its client, and is not one of them.
   *
   * @param host - the host's view
   * @returns each agent's view with the credentials that bind it to the host
   * @throws where the register cannot say, or an entry cannot be parsed
   */
  private agentsOnHost(host: Json): Array<{ view: Json, bindings: Json[] }> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.agentsOnHost().");
    const agents = this.deps.agents();
    const out: Array<{ view: Json, bindings: Json[] }> = [];
    const seen: string[] = [];
    const rows: Json[][] = this.deps.hosts().clientIdsOf(host).map(
      (clientId: string): Json[] => agents.holders('oauth-client', clientId))
      .concat([agents.namingHost(String(host.id || ''))]);
    rows.forEach((found: Json[]): void => {
      found.forEach((held: Json): void => {
        if (!agents.Agents.bundle(held.records)) {
          // It may be on this host, and nobody can say: not "one agent".
          throw new Error('the credentials of an agent could not be read');
        }
        const view = agents.viewOf(held);
        const bindings = this.bindingsTo(view, host);
        const id = String(view.id || '');
        if (!id || !bindings.length || seen.indexOf(id) >= 0 ||
            ENDED.indexOf(String(view.effectiveLifecycle)) >= 0) {
          return;
        }
        seen.push(id);
        out.push({ view: view, bindings: bindings });
      });
    });
    log.debug("Leaving AgentProof.agentsOnHost(). " + out.length);
    return out;
  }

  /**
   * With no proof: the host's only agent, if it may act now.
   *
   * @param hostId - the client's host
   * @param host - its view
   * @returns the agent `via: 'alone'`, or a refusal
   * @throws where a register cannot say
   */
  private alone(hostId: string, host: Json): ProofAnswer {
    const { log } = this.deps;
    log.debug("Entering AgentProof.alone().");
    const on = this.agentsOnHost(host);
    if (!on.length) {
      log.debug("Leaving AgentProof.alone(). None.");
      return this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
    }
    if (on.length > 1) {
      log.debug("Leaving AgentProof.alone(). Several.");
      return this.refuse('STS-AGENT-1039', SEVERAL);
    }
    const usable = on[0].bindings.filter((one: Json) => one.usable === true);
    if (!usable.length) {
      log.debug("Leaving AgentProof.alone(). Not usable.");
      return this.refuse('STS-AGENT-1041', ALONE_UNUSABLE);
    }
    const out: ProvedAgent = { ok: true,
      agent: 'urn:uuid:' + String(on[0].view.id), host: hostId,
      hosts: [hostId], via: 'alone', credential: String(usable[0].id) };
    log.debug("Leaving AgentProof.alone().");
    return out;
  }

  // A refusal where `realm.id` names a realm that is not the ambient one;
  // null where it names it, or nothing.
  private otherRealm(realm?: ProofRealm): ProofRefusal | null {
    const { log, realms: register } = this.deps;
    log.debug("Entering AgentProof.otherRealm().");
    const given = realm && realm.id !== undefined && realm.id !== null;
    const named = given && typeof realm.id === 'string' ? realm.id : null;
    const out = given && named !== String(register.currentId() || '')
      ? this.refuse('STS-AGENT-1046', OTHER_REALM) : null;
    log.debug("Leaving AgentProof.otherRealm(). " + !out);
    return out;
  }

  // A refusal, marked with its code. Not logged above debug: the door that
  // asked records it, once.
  private refuse(code: string, sentence: string): ProofRefusal {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentProof.refuse(). " + code);
    const out: ProofRefusal = { ok: false, code: code, sentence: sentence,
                                errors: [sentence] };
    codes.mark(out, code);
    log.debug("Leaving AgentProof.refuse().");
    return out;
  }

  // For a debug line: the way, or the code.
  private outcome(answer: ProofAnswer): string {
    this.deps.log.debug("Entering AgentProof.outcome().");
    this.deps.log.debug("Leaving AgentProof.outcome().");
    return answer.ok === true ? answer.via : answer.code;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE (#50, R2). TRANSITIONAL, as `common/realm_chooser.ts`'s is:
// the facades below forward to an instance the composition root installs
// once a door uses this module; until then, and in a process with no root,
// a default built from `defaultDeps()`.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AgentProof>(
  'common/agent_proof',
  () => new AgentProof(AgentProof.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Which agent is asking, by a credential of its own (#3597). A library: no
 * route.
 * @namespace
 */
export = {
  AgentProof: AgentProof,
  /**
   * Installs the instance the composition root built.
   * @param instance - the instance
   */
  installInstance: (instance: AgentProof): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  svidAgent: slot.forward('svidAgent'),
  agentOf: slot.forward('agentOf'),
  ofRequest: slot.forward('ofRequest'),
  onRequest: slot.forward('onRequest'),
  authenticated: slot.forward('authenticated'),
  isActorToken: AgentProof.isActorToken
};
