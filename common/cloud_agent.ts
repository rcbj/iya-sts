// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: common/cloud_agent.ts
// ---------------------------------------------------------------------------
// THE CONNECTION A CLOUD PROVIDER'S SDK OPENS, HELD TO THE OUTBOUND LIST
// (#2481, rcbj on #2515: "do what can be done reasonably").
//
// Every outbound call this service makes asks `security.outboundAllowedHosts`
// (`federation/federation_http.ts`, `vetHost()`), and until this module the
// cloud SDKs did not: the AWS, Google and Azure clients a key-encryption key,
// a secret destination, a database password or a mail transport is reached
// through opened their own connections wherever their configuration — or an
// `AWS_ENDPOINT_URL` in the environment — pointed them.
//
// **EACH SDK THAT TAKES AN AGENT IS GIVEN ONE OF THESE.** Its
// `createConnection()` asks `vetHost()` FIRST and opens the connection only
// when that passes, pinned to the address it vetted (the same
// `pinnedLookup()` every other dialer uses), so the connection cannot reach
// another address by a second resolution. In product a cloud metadata name
// or address is refused before the list is asked. A refusal is the
// connection's error, which the SDK reports as its call failing, and is
// recorded as STS-CORE-0188 once per provider and host per process (a state,
// not a line per request).
//
// **A PROVIDER'S OWN SERVICE DOMAINS ARE PERMITTED WITHOUT AN ENTRY, AND ONLY
// FOR THAT PROVIDER'S SDK** (`SUFFIXES`). An agent is made for one provider,
// and only at the call that uses the provider an operator configured (a
// key-encryption key in AWS KMS, a destination in Azure Key Vault, mail
// through SES), so `.amazonaws.com` is permitted to the AWS clients and to
// nothing else, and the Azure clients still need an entry to reach it.
// Without this a fresh product install, whose list is empty, could not reach
// its own KMS. Any other host — an endpoint override such as LocalStack, a
// private link name, a sovereign cloud's domain — must be on the list.
// China regions (`.amazonaws.com.cn`) and Azure's national clouds are not
// implied: nothing in this service configures them, and an operator who
// uses one lists its domain.
//
// **NOT EVERY SDK TAKES AN AGENT, AND THOSE THAT DO NOT STAY EXEMPT**:
// Google Cloud's Secret Manager and KMS clients speak gRPC (HTTP/2 through
// `@grpc/grpc-js`, which takes no node agent), and their endpoint is the
// SDK's own `*.googleapis.com`, which no setting here can change. The
// credential providers — the AWS default chain, Azure's
// `DefaultAzureCredential`, Google's application default credentials — reach
// the platform's own identity endpoint, a metadata address by design, and
// are left as they are. `docs/v1.2.0/communications.md` lists both.
// ---------------------------------------------------------------------------

import http = require('http');
import https = require('https');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');

const log = helpers.log;

/** The cloud providers whose SDKs this service uses. */
type Provider = 'aws' | 'gcp' | 'azure';

// Each provider's own service domains: a leading dot names a suffix, any
// other entry one host. Only the domains the code here reaches: AWS's
// regional endpoints, Google's APIs and token endpoint, and an Azure vault,
// an Azure Communication Services resource, Entra ID's sign-in host (a
// destination's client-secret credential) and Resource Manager (the SPIFFE
// Azure attestor's look-ups).
const SUFFIXES: Readonly<Record<Provider, readonly string[]>> = Object.freeze({
  aws: Object.freeze(['.amazonaws.com']),
  gcp: Object.freeze(['.googleapis.com']),
  azure: Object.freeze(['.vault.azure.net', '.communication.azure.com',
                        'login.microsoftonline.com', 'management.azure.com'])
});

/** What `vetHost()` answers. */
interface Vetted {
  ok: boolean;
  address: string;
  family: number;
  kind?: string;
  why?: string;
}

/** What the agent needs from the dialer, a slot in tests. */
interface Deps {
  vetHost: (host: string, options: any) => Promise<Vetted>;
  pinnedLookup: (vetted: Vetted) => any;
}

// One pair of agents per provider, made at first use: the SDK keeps its
// connections alive in it, and a kept connection was vetted when it opened.
const made: Map<string, { http: http.Agent, https: https.Agent }> = new Map();

// The provider and host pairs already recorded as refused.
const recorded: Set<string> = new Set();

/**
 * The agents a cloud provider's SDK is given, and the one test they apply.
 * A static utility class; its only state is the agents it made.
 */
class CloudAgent {
  static readonly SUFFIXES = SUFFIXES;

  // The dialer, required lazily: `federation_http` requires much of the
  // service, and `secrets.js` (which builds the AWS options) is loaded long
  // before it may be.
  static deps: Deps | null = null;

  /**
   * The dialer's two functions, or the test's.
   *
   * @returns the dependencies
   */
  static dialer(): Deps {
    log.debug("Entering CloudAgent.dialer().");
    if (CloudAgent.deps) {
      log.debug("Leaving CloudAgent.dialer(). Given.");
      return CloudAgent.deps;
    }
    const federationHttp = require('../federation/federation_http');
    log.debug("Leaving CloudAgent.dialer().");
    return {
      vetHost: federationHttp.vetHost,
      pinnedLookup: federationHttp.pinnedLookup
    };
  }

  /**
   * Asks the outbound policy about one host for one provider's SDK: the
   * list, or the provider's own domains, then the product metadata refusal
   * and the pin.
   *
   * @param provider - `aws`, `gcp` or `azure`
   * @param host - the host the SDK is about to connect to
   * @returns `vetHost()`'s answer
   */
  static vet(provider: Provider, host: string): Promise<Vetted> {
    log.debug("Entering CloudAgent.vet(). " + provider + " " + host);
    const deps = CloudAgent.dialer();
    log.debug("Leaving CloudAgent.vet().");
    // A destination an administrator configured, as every other one is
    // (`internalAllowed`): a private endpoint is dialled when
    // `security.outboundAllowedHosts` admits it, or whatever the deprecated
    // `security.blockPrivateAddresses` says (#2587), and pinned.
    return deps.vetHost(host, {
      internalAllowed: true,
      implicitSuffixes: SUFFIXES[provider] || []
    });
  }

  /**
   * The error a refused connection fails with, marked STS-CORE-0188 and
   * recorded once per provider and host.
   *
   * @param provider - the provider
   * @param host - the host refused
   * @param why - the policy's sentence
   * @returns the error
   */
  static refusal(provider: string, host: string, why: string): Error {
    log.debug("Entering CloudAgent.refusal().");
    const text = 'the ' + provider + ' SDK may not connect to "' + host +
      '": ' + (why || 'the outbound policy refused it') + ' A cloud ' +
      'provider\'s own service domains are permitted to its SDK; any other ' +
      'host must be in security.outboundAllowedHosts.';
    const key = provider + ' ' + host;
    if (!recorded.has(key)) {
      recorded.add(key);
      log.warn(errorCodes.tag('STS-CORE-0188') + text);
    }
    const error: any = new Error(text);
    error.code = 'STS_OUTBOUND_REFUSED';
    errorCodes.mark(error, 'STS-CORE-0188');
    log.debug("Leaving CloudAgent.refusal().");
    return error;
  }

  /**
   * A `createConnection()` that vets the host and then opens the
   * connection the agent's own class would, pinned.
   *
   * @param provider - the provider
   * @param base - the class's own `createConnection`
   * @returns the function, to install on an agent
   */
  static connector(provider: Provider, base: Function): Function {
    log.debug("Entering CloudAgent.connector(). " + provider);
    log.debug("Leaving CloudAgent.connector().");
    // Node's agent takes a `createConnection` that answers through its
    // callback rather than returning a socket (`agent.createConnection(
    // options[, callback])`): the vetting is asynchronous, and nothing is
    // opened before it ends.
    return function createConnection(this: any, options: any,
                                     callback: Function): undefined {
      log.debug("Entering createConnection().");
      const agent = this;
      const host = String((options && (options.host || options.hostname)) ||
                          'localhost').replace(/^\[|\]$/g, '');
      CloudAgent.vet(provider, host).then(function (vetted) {
        if (!vetted.ok) {
          callback(CloudAgent.refusal(provider, host, vetted.why || ''));
          return;
        }
        const pinned = Object.assign({}, options);
        if (vetted.address) {
          pinned.lookup = CloudAgent.dialer().pinnedLookup(vetted);
        }
        let socket: any = null;
        try {
          socket = base.call(agent, pinned);
        } catch (e) {
          log.debug("Caught in createConnection(): " +
                    ((e && e.message) || e));
          callback(e);
          return;
        }
        callback(null, socket);
      }, function (e: any) {
        log.debug("Caught in createConnection(): " + ((e && e.message) || e));
        callback(e);
      });
      log.debug("Leaving createConnection().");
      return undefined;
    };
  }

  /**
   * The agents one provider's SDK is given, made once per process.
   *
   * @param provider - `aws`, `gcp` or `azure`
   * @returns `{ http, https }`
   */
  static forProvider(provider: Provider):
      { http: http.Agent, https: https.Agent } {
    log.debug("Entering CloudAgent.forProvider(). " + provider);
    const kept = made.get(provider);
    if (kept) {
      log.debug("Leaving CloudAgent.forProvider(). Kept.");
      return kept;
    }
    const secure: any = new https.Agent({ keepAlive: true });
    secure.createConnection = CloudAgent.connector(provider,
      (https.Agent.prototype as any).createConnection);
    const plain: any = new http.Agent({ keepAlive: true });
    plain.createConnection = CloudAgent.connector(provider,
      (http.Agent.prototype as any).createConnection);
    secure.stsCloudProvider = provider;
    plain.stsCloudProvider = provider;
    const pair = { http: plain as http.Agent, https: secure as https.Agent };
    made.set(provider, pair);
    log.debug("Leaving CloudAgent.forProvider().");
    return pair;
  }

  /**
   * Forgets the agents and the refusals recorded, for a test.
   */
  static reset(): void {
    log.debug("Entering CloudAgent.reset().");
    made.forEach(function (pair) {
      pair.http.destroy();
      pair.https.destroy();
    });
    made.clear();
    recorded.clear();
    log.debug("Leaving CloudAgent.reset().");
  }
}

export = CloudAgent;
