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
// WHERE AN AGENT'S HOST COMES FROM, TODAY. Until a later round of #3597 has an
// agent name its host directly, an agent is on a host through its ACTIVE
// credentials, as `agent_question.ts` reads it: an OAuth client that the
// host's application registers (`AgentHosts.hostsOfClient()`), or an outside
// platform whose registration names a host (`AgentPlatforms.hostFor()`).
// Both readings are in `hostsOfAgent()` and `agentsOnHost()` alone, marked
// TRANSITIONAL, so the later round changes those two and nothing else here.
// The agents a host has are counted by its application's client ids; a
// platform's agents do not authenticate as the host's client, so they cannot
// be mistaken for one of its agents and are not counted.
//
// THE VERIFICATION IS SPIFFE'S, NOT THIS FILE'S. The SVID is checked by
// `spiffe/spiffe_ca.ts`'s `validateJwtSvid()`, the same call
// `oauth-oidc/agent_workload_actor.ts` makes, against this realm's trust
// domain or a federated one, with no leeway on `exp`, and addressed to one of
// the audiences the realm is reached at: its token endpoint and its issuer,
// as that file asks. All the cryptography is under it, in `crypto.js`.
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
// Nothing here writes, so two requests at once cannot disturb each other.
//
// WHAT CANNOT BE READ REFUSES (STS-AGENT-1044), as everywhere in the agent
// registers: a register that throws is never "no agent".
//
// A LIBRARY (rule 3): it registers no route and changes nothing. It requires
// nothing at load beyond `helpers`, `error_codes`, `realms` and
// `instance_slot`; the registers it reads (`agents.ts`, `agent_hosts.ts`,
// `agent_platforms.ts`, `spiffe/spiffe_ca.ts`,
// `oauth-oidc/jwt_access_token.ts`) are required when first asked, and none
// of them requires this module, so it closes no cycle and its place in the
// require order is not a place. Nothing calls it yet but its test
// (`tests/agent_proof.js`); the doors move onto it in later rounds.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import InstanceSlot = require('./instance_slot');

type Json = any;

/** How the agent was told apart. */
type Via = 'jwt-svid' | 'actor-token' | 'mtls' | 'dpop' | 'alone';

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
 * The realm a proof is checked in. `id` is the realm (the ambient one when
 * left out); `base` is the authorization server's base URL the request came
 * to, whose token endpoint and issuer the SVID must be addressed to; a door
 * that is not the token endpoint names its own `audiences` instead.
 */
interface ProofRealm {
  id?: string;
  base?: string;
  audiences?: string[];
  /** How many seconds past its `exp` a JWT-SVID is still taken; 0 unless a
   *  protocol has a tolerance of its own (KAIF, #3625). */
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
  Agents: { bundle(raw: string): Json | null };
}

/** The parts of the host register this module reads. */
interface HostsReader {
  hostsOfClient(clientId: unknown): string[];
  hostForClient(clientId: unknown): string;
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
    get(id: string): Json;
    run(realm: Json, fn: () => unknown): unknown;
  };
  agents(): AgentsReader;
  hosts(): HostsReader;
  /** The host an outside platform's registration names, or ''. */
  platformHost(issuer: string, tenant: string): string;
  /** `SpiffeCa.validateJwtSvid()`, in the realm named. */
  validateJwtSvid(token: string, audience: string, realmId: string,
    skewS: number):
    Promise<Json>;
  /** This authorization server's issuer at a base URL. */
  issuerFor(base: string): string;
}

const NOT_VERIFIED = 'The JWT-SVID did not verify.';
const NOT_AGENT = 'The SVID names no active credential of exactly one ' +
  'active agent.';
const NO_HOST_OF_AGENT = 'The agent runs on no agent host here.';
const NOT_CLIENTS = 'The agent does not run on the host whose application ' +
  'is this client.';
const SEVERAL = 'Several agents run on this client\'s host, so the agent ' +
  'has to prove itself with a credential of its own.';
const NO_AGENT_HERE = 'No agent runs on a host whose application is this ' +
  'client.';
const ALONE_UNUSABLE = 'The one agent on this client\'s host may not act ' +
  'now: it, or its credential, is not active.';
const NOT_YET = 'That kind of agent proof is not supported yet: ';
const MALFORMED = 'Name the client, and give the agent\'s proof as a kind ' +
  'and its credential.';
const UNREADABLE = 'Which agent this is could not be read.';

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
      platformHost: function (issuer: string, tenant: string): string {
        return String(require('./agent_platforms').hostFor(issuer, tenant) ||
          '');
      },
      validateJwtSvid: function (token: string, audience: string,
          realmId: string, skewS: number): Promise<Json> {
        return require('../spiffe/spiffe_ca').validateJwtSvid(token,
          audience, { realm: realmId, clockTolerance: skewS });
      },
      issuerFor: function (base: string): string {
        return require('../oauth-oidc/jwt_access_token').issuerFor(base);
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
   * @param realm - the realm, and where it was reached (`ProofRealm`)
   * @returns the agent, its hosts and the SVID's expiry, or a refusal
   */
  async svidAgent(svid: string, realm: ProofRealm): Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.svidAgent().");
    const out = await this.inRealm(realm, (): Promise<ProofAnswer> =>
      this.bySvid(svid, realm));
    log.debug("Leaving AgentProof.svidAgent(). " + this.outcome(out));
    return out;
  }

  /**
   * Which agent on the client's host is asking: the one a proof names, or,
   * with no proof, the host's only agent.
   *
   * @param proof - `{ kind, ... }`, or null for none
   * @param client - the client id the request authenticated as
   * @param realm - the realm, and where it was reached (`ProofRealm`)
   * @returns the agent, the client's host and how it was told apart, or a
   *   refusal
   */
  async agentOf(proof: AgentProofInput | null, client: string,
      realm: ProofRealm): Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.agentOf().");
    const out = await this.inRealm(realm, (): Promise<ProofAnswer> =>
      this.ofClient(proof, client, realm));
    log.debug("Leaving AgentProof.agentOf(). " + this.outcome(out));
    return out;
  }

  // agentOf(), in the realm.
  private async ofClient(proof: AgentProofInput | null, client: string,
      realm: ProofRealm): Promise<ProofAnswer> {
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
      const host = String(this.deps.hosts().hostForClient(clientId) || '');
      if (!proof) {
        out = host ? this.alone(host) :
          this.refuse('STS-AGENT-1040', NO_AGENT_HERE);
      } else if (proof.kind === 'jwt-svid') {
        const proved = await this.bySvid(String(proof.svid || ''), realm);
        out = proved.ok !== true ? proved
          : !host ? this.refuse('STS-AGENT-1040', NO_AGENT_HERE)
            : proved.hosts.indexOf(host) < 0
              ? this.refuse('STS-AGENT-1038', NOT_CLIENTS)
              : Object.assign({}, proved, { host: host, hosts: [host] });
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

  // svidAgent(), in the realm: verified, then named, then placed.
  private async bySvid(svid: string, realm: ProofRealm):
      Promise<ProofAnswer> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.bySvid().");
    let out: ProofAnswer;
    try {
      const verified = await this.verified(svid, realm);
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
      out = !hosts.length ? this.refuse('STS-AGENT-1037', NO_HOST_OF_AGENT)
        : { ok: true, agent: named.agent,
            host: hosts.length === 1 ? hosts[0] : '', hosts: hosts,
            via: 'jwt-svid', credential: named.credential,
            spiffeId: verified.spiffeId, expiresAt: verified.expiresAt };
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
   * The SPIFFE ID a JWT-SVID verifies to, against any one of the audiences
   * the realm is reached at, and its `exp`.
   *
   * @param svid - the JWT-SVID
   * @param realm - where the realm was reached
   * @returns the SPIFFE ID and the expiry in seconds, or a refusal
   */
  private async verified(svid: string, realm: ProofRealm): Promise<Verified> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.verified().");
    const audiences = this.audiencesOf(realm);
    const realmId = String(this.deps.realms.currentId() || '');
    let checked: Json = null;
    for (const audience of audiences) {
      if (!svid) {
        break;
      }
      checked = await this.deps.validateJwtSvid(svid, audience, realmId,
        Number(realm && realm.skewS) || 0);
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

  // The audiences an SVID may be addressed to: those a door names, or the
  // realm's token endpoint and issuer at the base it was reached at, which
  // are what `oauth2.ts` asks of an actor_token. Empty verifies nothing.
  private audiencesOf(realm: ProofRealm): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentProof.audiencesOf().");
    const given = realm && Array.isArray(realm.audiences)
      ? realm.audiences : null;
    const base = realm && typeof realm.base === 'string'
      ? realm.base.replace(/\/+$/, '') : '';
    const all = given ? given.map(String)
      : base ? [base + '/oauth2/token', this.deps.issuerFor(base)] : [];
    const out = all.filter((one, i) => !!one && all.indexOf(one) === i);
    log.debug("Leaving AgentProof.audiencesOf(). " + out.length);
    return out;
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
    // And the entry, once, which everything after this reads.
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
   * TRANSITIONAL (#3597): the hosts an agent runs on, through its ACTIVE
   * OAuth clients and platforms, until an agent names its hosts itself. A
   * host the register no longer returns, or that names no application, is
   * not one: a host deleted since the index was written runs nothing.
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
      if (one.status !== 'active') {
        return;
      }
      if (one.kind === 'oauth-client') {
        at.push(...hosts.hostsOfClient(String(one.ref)));
      } else if (one.kind === 'workload') {
        at.push(this.deps.platformHost(String(one.issuer || ''),
          String(one.tenant || '')));
      }
    });
    const out = at.filter((id, i) => !!id && at.indexOf(id) === i &&
      this.liveHost(id) !== null);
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
   * TRANSITIONAL (#3597): every agent on a host, by the client ids of its
   * application, whatever the state of the binding short of revoked and of
   * the agent short of ended (see CONCURRENT ROTATION above), and for each
   * the binding that puts it there.
   *
   * @param host - the host's view
   * @returns each agent's view with the credentials that bind it to the host
   * @throws where the register cannot say, or an entry cannot be parsed
   */
  private agentsOnHost(host: Json): Array<{ view: Json, bindings: Json[] }> {
    const { log } = this.deps;
    log.debug("Entering AgentProof.agentsOnHost().");
    const agents = this.deps.agents();
    const clientIds = this.deps.hosts().clientIdsOf(host);
    const out: Array<{ view: Json, bindings: Json[] }> = [];
    const seen: string[] = [];
    clientIds.forEach((clientId: string): void => {
      agents.holders('oauth-client', clientId).forEach((held: Json): void => {
        if (!agents.Agents.bundle(held.records)) {
          // It may be on this host, and nobody can say: not "one agent".
          throw new Error('the credentials of an agent could not be read');
        }
        const view = agents.viewOf(held);
        const bindings = (view.credentials as Json[]).filter((one: Json) =>
          one.kind === 'oauth-client' && one.status !== 'revoked' &&
          clientIds.indexOf(String(one.ref)) >= 0);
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
   * @returns the agent `via: 'alone'`, or a refusal
   * @throws where a register cannot say
   */
  private alone(hostId: string): ProofAnswer {
    const { log } = this.deps;
    log.debug("Entering AgentProof.alone().");
    const host = this.liveHost(hostId);
    const on = host ? this.agentsOnHost(host) : [];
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

  // Runs `fn` in the realm named, or the ambient one. A realm this process
  // does not have refuses.
  private async inRealm(realm: ProofRealm,
      fn: () => Promise<ProofAnswer>): Promise<ProofAnswer> {
    const { log, realms: register } = this.deps;
    log.debug("Entering AgentProof.inRealm().");
    const id = realm && typeof realm.id === 'string' ? realm.id.trim() : '';
    if (!id || id === String(register.currentId() || '')) {
      log.debug("Leaving AgentProof.inRealm(). Ambient.");
      return fn();
    }
    let record: Json = null;
    try {
      record = register.get(id);
    } catch (e) {
      log.debug("Caught in AgentProof.inRealm(): " +
        ((e && (e as Error).message) || e));
    }
    if (!record) {
      log.debug("Leaving AgentProof.inRealm(). No such realm.");
      return this.refuse('STS-AGENT-1044', UNREADABLE);
    }
    log.debug("Leaving AgentProof.inRealm(). " + id);
    return register.run(record, fn) as Promise<ProofAnswer>;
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
