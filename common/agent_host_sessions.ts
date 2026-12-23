// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_host_sessions.ts
//
// ---------------------------------------------------------------------------
// WHEN A HOST'S SESSION OPENS (#3028, section 17).
//
// A host's session opens when the host's own OAuth client has
// authenticated, and nothing else opens one. The caller is the endpoint
// that verified it (the token endpoint, GNAP, WS-Trust), and it says so
// with `authenticated`: what a request names is never read here. The
// device grant is the one a public client may open a session by, because
// what authenticates there is the person who approved the device.
//
// ONE SESSION A GRANT. The session is found by the grant that opened it:
// its refresh family, which every rotation keeps, or the one token of a
// grant that has no refresh token. Its id is worked out from the grant, so
// two processes answering at once open one session. A refresh continues
// its session and never revives one that has ended.
//
// A CLIENT THAT AUTHENTICATES WITHOUT A GRANT OF ITS OWN, to exchange
// somebody's token, works in the session it used last. With none live it
// opens one, the same for every process that day.
//
// ENDING A SESSION ENDS WHAT IT RESTS ON. Otherwise its refresh token
// would go on being answered for a session an administrator has ended.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import stsCrypto = require('./crypto');
import writeScope = require('../persistence/write_scope');

type Json = any;

const DAY_MS = 24 * 60 * 60 * 1000;

/** How often an exchange writes that its session was used. */
const TOUCH_MS = 5 * 60 * 1000;

/** Sessions of a day a host may open with no grant of its own. */
const DIRECT_CAP = 100;

interface SessionDeps {
  log: typeof helpers.log;
  hosts(): Json;
  metrics(): Json;
  stats(): Json;
  bcp(): Json;
  realm(): string;
  now(): number;
}

/** A token as its session is told of it. */
interface Issued {
  jti: string;
  /** Epoch milliseconds, or 0 when it states none. */
  exp: number;
}

interface Grant {
  clientId: string;
  /** Whether the client, or the person at its device, authenticated. */
  authenticated: boolean;
  /** The mechanism, for the console. */
  how: string;
  /** The refresh family, or '' for a grant with no refresh token. */
  family: string;
  refresh: Issued | null;
  access: Issued | null;
}

/**
 * The sessions of agent hosts, as authentication opens them (#3028).
 */
class AgentHostSessions {
  private readonly deps: SessionDeps;

  /**
   * @param deps - any of the dependencies; an omitted one is this
   *   module's own
   */
  constructor(deps?: Partial<SessionDeps>) {
    this.deps = Object.assign(AgentHostSessions.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentHostSessions.constructor().");
    this.deps.log.debug("Leaving AgentHostSessions.constructor().");
  }

  /**
   * The dependencies built from this module's own requires.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): SessionDeps {
    helpers.log.debug("Entering AgentHostSessions.defaultDeps().");
    helpers.log.debug("Leaving AgentHostSessions.defaultDeps().");
    return {
      log: helpers.log,
      hosts: function (): Json {
        return require('./agent_hosts');
      },
      metrics: function (): Json {
        return require('./agent_metrics');
      },
      stats: function (): Json {
        return require('./admin_stats');
      },
      bcp: function (): Json {
        return require('../oauth-oidc/oauth2_bcp');
      },
      realm: function (): string {
        return String(realms.currentId());
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  /**
   * The id of the session a grant opens. It tells nothing of the grant.
   *
   * @param host - the host
   * @param grant - what the grant is found by
   * @returns the id
   */
  private idOf(host: string, grant: string): string {
    const { log, realm } = this.deps;
    log.debug("Entering AgentHostSessions.idOf().");
    const out = 'hs-' + stsCrypto.sha256Hex(
      JSON.stringify([realm(), host, grant])).slice(0, 40);
    log.debug("Leaving AgentHostSessions.idOf().");
    return out;
  }

  /**
   * Opens a session, unless one of this id has been.
   *
   * @param host - the host
   * @param id - the session's id
   * @param grant - what the grant is found by
   * @param client - the client that authenticated
   * @param how - the mechanism
   * @returns the id, or '' where that session has ended or the host is gone
   */
  private open(host: string, id: string, grant: string, client: string,
      how: string): string {
    const { log, now } = this.deps;
    log.debug("Entering AgentHostSessions.open(). " + how);
    const hosts = this.deps.hosts();
    const held = hosts.sessionRow(host, id);
    if (held) {
      log.debug("Leaving AgentHostSessions.open(). Opened already.");
      return hosts.isLive(held) ? id : '';
    }
    hosts.makeRoom(host);
    const opened = hosts.openSession(host, { authenticated: true,
      sessionId: id, clientId: client, quiet: true });
    if (opened.ok === true) {
      hosts.noteUse(host, id, { used: now() },
        { grant: grant, client: client, how: how });
    }
    log.debug("Leaving AgentHostSessions.open(). " + opened.ok);
    return opened.ok === true ? id : '';
  }

  /**
   * A grant has been issued to a client: opens its host's session, or
   * continues it, and makes it the request's.
   *
   * @param grant - who authenticated, how, and what was issued
   * @returns the session's id, or '' where there is none
   */
  issued(grant: Grant): string {
    const { log, now } = this.deps;
    log.debug("Entering AgentHostSessions.issued(). " + grant.how);
    const hosts = this.deps.hosts();
    const host = hosts.hostForClient(grant.clientId);
    // An encrypted access token with no refresh token names nothing.
    const key = grant.family || (grant.access && grant.access.jti) ||
      stsCrypto.randomUuid();
    if (!host) {
      this.deps.metrics().settle(null, '');
      log.debug("Leaving AgentHostSessions.issued(). No host.");
      return '';
    }
    const held = hosts.sessionOfGrant(host, key);
    let id = '';
    if (held) {
      id = hosts.isLive(held) ? held.id : '';
    } else if (grant.authenticated) {
      id = this.open(host, this.idOf(host, key), key, grant.clientId,
        grant.how);
    }
    if (id) {
      hosts.noteUse(host, id, {
        used: now(),
        refresh: grant.refresh ? grant.refresh.jti : '',
        until: grant.refresh ? grant.refresh.exp : 0,
        token: grant.access ? grant.access.jti : ''
      });
    }
    this.deps.metrics().settle(null, id);
    log.debug("Leaving AgentHostSessions.issued(). " + !!id);
    return id;
  }

  /**
   * A host's client has authenticated for something other than a grant of
   * its own: the session it used last is the request's, or a new one.
   *
   * @param clientId - the client
   * @param authenticated - whether its credential was verified
   * @param how - the mechanism
   * @returns the session's id, or ''
   */
  acting(clientId: string, authenticated: boolean, how: string): string {
    const { log, now } = this.deps;
    log.debug("Entering AgentHostSessions.acting(). " + how);
    const hosts = this.deps.hosts();
    const host = authenticated ? hosts.hostForClient(clientId) : '';
    if (!host) {
      log.debug("Leaving AgentHostSessions.acting(). No host.");
      return '';
    }
    // Other requests work in this session while this one is open, so what is
    // written of it is no part of this one's unit of work.
    const id = writeScope.independent((): string => {
      const latest = hosts.latestSession(host);
      if (latest) {
        if (now() - (latest.used || 0) > TOUCH_MS) {
          hosts.noteUse(host, latest.id, { used: now() });
        }
        return latest.id;
      }
      const day = Math.floor(now() / DAY_MS);
      let opened = '';
      for (let n = 0; n < DIRECT_CAP && !opened; n += 1) {
        const key = ['direct', clientId, day, n].join(' ');
        opened = this.open(host, this.idOf(host, key), key, clientId, how);
      }
      return opened;
    }) as string;
    this.deps.metrics().settle(null, id);
    log.debug("Leaving AgentHostSessions.acting(). " + !!id);
    return id;
  }

  /**
   * Revokes the grant, or the tokens, that a session which has just been
   * ended rests on.
   *
   * @param hostId - the host
   * @param sessionId - the session
   * @returns a promise that settles when they are revoked
   */
  async released(hostId: string, sessionId: string): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostSessions.released().");
    const row = this.deps.hosts().sessionRow(hostId, sessionId) || {};
    const stats = this.deps.stats();
    const via = 'the end of its agent host\'s session';
    const how = { initiatingEntity: 'admin' };
    if (row.refresh && row.grant) {
      const bcp = this.deps.bcp();
      bcp.grantMembersOf(row.grant, row.refresh).forEach(
        function (jti: string) {
          stats.revoke(jti, via, how);
        });
      if (!await bcp.revokeFamily(row.grant, row.client)) {
        log.warn(errorCodes.tag('STS-AGENT-0582') + 'agent hosts: the ' +
          'session was ended, and a refresh token of its grant minted on ' +
          'another node at the same moment may still be answered.');
      }
    }
    (row.tokens || []).forEach(function (one: string) {
      stats.revoke(one.slice(one.indexOf(':') + 1), via, how);
    });
    log.debug("Leaving AgentHostSessions.released().");
  }
}

const agentHostSessions = new AgentHostSessions();

export = agentHostSessions;
