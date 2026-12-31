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
// certificate, and the agent's own key as its DPoP key. THIS ROUND IMPLEMENTS
// THE JWT-SVID ONLY; the other three answer STS-AGENT-1042, marked
// TRANSITIONAL below, until later rounds of #3597 fill them in.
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
// THE VERIFICATION IS SPIFFE'S, NOT THIS FILE'S. The SVID is checked by
// `spiffe/spiffe_ca.ts`'s `validateJwtSvid()`, the same call
// `oauth-oidc/agent_workload_actor.ts` makes, against this realm's trust
// domain or a federated one, with no leeway on `exp`. All the cryptography is
// under it, in `crypto.js`.
//
// AN SVID IS ADDRESSED TO THIS REALM AS IT IS CONFIGURED, never as a request
// names it. Its audience has to be the realm's token endpoint on the pinned
// public base (`helpers.pinnedBaseUrl('oauth-oidc')`, `global.publicBaseUrl`
// or the advertised listener's, with the realm's prefix) or its issuer
// (`oauth2.issuer` where it is pinned, the same base otherwise). A `Host`
// header chooses neither, so an SVID minted for another service's token
// endpoint is refused whatever the request said. A realm that pins neither has
// no audience an SVID can be addressed to, and every SVID is refused
// (STS-AGENT-1045).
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
//   * for an SVID the register's own check (`Agents.workload()`, which also
//     asks for a current attestation where the realm requires one) runs
//     first and the entry is read after it: a credential suspended, revoked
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
// Nothing here writes, so two requests at once cannot disturb each other.
//
// WHAT CANNOT BE READ REFUSES (STS-AGENT-1044), as everywhere in the agent
// registers: a register that throws is never "no agent".
//
// A LIBRARY (rule 3): it registers no route and changes nothing. It requires
// nothing at load beyond `helpers`, `error_codes`, `realms` and
// `instance_slot`; the registers it reads (`agents.ts`, `agent_hosts.ts`,
// `spiffe/spiffe_ca.ts`, `oauth-oidc/jwt_access_token.ts`) are required when
// first asked, and none
// of them requires this module, so it closes no cycle and its place in the
// require order is not a place. Nothing calls it yet but its tests
// (`tests/agent_proof.js`, `tests/agent_names_host.js`); the doors move onto
// it in later rounds.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import InstanceSlot = require('./instance_slot');

type Json = any;

/** How the agent was told apart. */
type Via = 'jwt-svid' | 'actor-token' | 'mtls' | 'dpop' | 'alone' |
  'own-client';

/** The kinds of proof an agent may give, of which this round knows one. */
type ProofKind = 'jwt-svid' | 'actor-token' | 'mtls' | 'dpop';

/**
 * A proof an agent gives of itself. `jwt-svid` carries the token as `svid`;
 * what the other kinds carry is for the rounds that implement them.
 */
interface AgentProofInput {
  kind: ProofKind;
  svid?: string;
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
   * For a JWT-SVID: its `exp`, in seconds since the epoch. Nothing issued
   * on the strength of it may outlive it (the KAIF work, #3625).
   */
  expiresAt?: number;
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

/** The parts of the agent register this module reads. */
interface AgentsReader {
  agentForReference(kind: string, ref: string): Json;
  workload(agentId: string, ref: string): Json;
  one(id: string): Json | null;
  viewOf(held: Json): Json;
  holders(kind: string, ref: string): Json[];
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
const NOT_YET = 'That kind of agent proof is not supported yet: ';
const MALFORMED = 'Name the client, and give the agent\'s proof as a kind ' +
  'and its credential.';
const UNREADABLE = 'Which agent this is could not be read.';
const NO_AUDIENCE = 'This realm pins neither its public base URL nor its ' +
  'issuer, so no JWT-SVID can be addressed to it.';
const OTHER_REALM = 'An agent\'s proof is checked only in the realm the ' +
  'request came to.';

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
      // A client no host's application registers may be an agent's own,
      // and that agent's hosts are those it names (#3695).
      if (!this.deps.hosts().applicationHostsOf(clientId).length) {
        out = await this.ownClient(proof, clientId);
        log.debug("Leaving AgentProof.ofClient(). Its own client.");
        return out;
      }
      const hostId = String(this.deps.hosts().hostForClient(clientId) || '');
      const host = hostId ? this.liveHost(hostId) : null;
      if (!proof) {
        out = host ? this.alone(hostId, host) :
          this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
      } else if (proof.kind === 'jwt-svid') {
        // Placed against the client's host below, not against every host.
        const proved = await this.bySvid(String(proof.svid || ''), false);
        // The same rule as the count with no proof: an ACTIVE binding of
        // this agent to one of the host's client ids, read from the one
        // entry `bySvid()` decided on.
        out = proved.ok !== true ? proved
          : !host ? this.refuse('STS-AGENT-1040', NO_AGENT_HERE)
            : !proved.view || !this.bindingsTo(proved.view, host)
              .some((one: Json) => one.usable === true)
              ? this.refuse('STS-AGENT-1038', NOT_CLIENTS)
              : this.answer(proved, hostId);
      } else if (['actor-token', 'mtls', 'dpop'].indexOf(proof.kind) >= 0) {
        // TRANSITIONAL (#3597): an actor_token signed with the agent's own
        // key, mutual TLS with its own certificate and its own key as the
        // DPoP key are rcbj's other three proofs. Later rounds implement
        // them here; until then each is refused, saying which.
        out = this.refuse('STS-AGENT-1042', NOT_YET + proof.kind + '.');
      } else {
        out = this.refuse('STS-AGENT-1043', MALFORMED);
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
   * The agent whose OWN OAuth client this is, on the hosts it names (#3695):
   * an application of its own, which no host names. The client is the
   * agent's alone, so with no proof it is that agent (`via: 'own-client'`)
   * while that credential is usable; a proof has to name the same agent. An
   * agent that names no host is on none here, as an agent was before.
   *
   * @param proof - `{ kind, ... }`, or null for none
   * @param clientId - the client the request authenticated as
   * @returns the agent and its hosts, or a refusal
   * @throws where a register cannot say
   */
  private async ownClient(proof: AgentProofInput | null, clientId: string):
      Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.ownClient().");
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
      log.debug("Leaving AgentProof.ownClient(). Several.");
      return this.refuse('STS-AGENT-1039', SEVERAL);
    }
    const view = held.length ? agents.viewOf(held[0]) : null;
    const hosts = view ? ((view.host || []) as string[]).filter((id) =>
      !!this.liveHost(String(id))) : [];
    if (!view || !hosts.length) {
      log.debug("Leaving AgentProof.ownClient(). On no host.");
      return this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
    }
    const usable = (view.credentials as Json[]).filter((one: Json) =>
      one.kind === 'oauth-client' && one.ref === clientId &&
      one.usable === true);
    let out: ProofAnswer;
    if (proof && proof.kind === 'jwt-svid') {
      const proved = await this.bySvid(String(proof.svid || ''), false);
      out = proved.ok !== true ? proved
        : proved.agent !== 'urn:uuid:' + String(view.id) || !usable.length
          ? this.refuse('STS-AGENT-1038', NOT_CLIENTS)
          : this.answerOn(proved, hosts);
    } else if (proof && ['actor-token', 'mtls', 'dpop']
      .indexOf(proof.kind) >= 0) {
      // TRANSITIONAL (#3597), as in `ofClient()`.
      out = this.refuse('STS-AGENT-1042', NOT_YET + proof.kind + '.');
    } else if (proof) {
      out = this.refuse('STS-AGENT-1043', MALFORMED);
    } else {
      out = !usable.length ? this.refuse('STS-AGENT-1061', OWN_UNUSABLE)
        : { ok: true, agent: 'urn:uuid:' + String(view.id),
            host: hosts.length === 1 ? hosts[0] : '', hosts: hosts,
            via: 'own-client', credential: String(usable[0].id) };
    }
    log.debug("Leaving AgentProof.ownClient().");
    return out;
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
  agentOf: slot.forward('agentOf')
};
