// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_configs.ts
//
// ---------------------------------------------------------------------------
// Every credential this issuer offers, by credential_configuration_id.
//
// One module, because "is this a configuration I offer" is asked from five
// places — the credential endpoint, authorization_details, the offer builder,
// the DID decision and the metadata — and a list that disagrees with itself
// between them is an issuer that advertises what it will then refuse.
//
// It is also the bottom of the dependency graph: it names the credentials
// without knowing how any of them is built, which is what lets both the OID4VCI
// module and the authorization server read it without requiring each other.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `VcConfigs` takes the logger and the settings reader through its
// constructor, and the constants are its static members. The module still
// exports every old name, as ONE `export =` at the bottom where
// `module.exports` was, with every constant computed at load as before — this
// file breaks require cycles (root `CLAUDE.md` rule 2), and what an early
// caller sees must not change. Since #50's R2 the composition root builds the
// instance and the functions are FACADES forwarding to it, which an early
// caller may hold without building anything; a process without the root
// builds a default at load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
// The wallet compatibility mode (#657).
import VcAlgorithms = require('./vc_algorithms');
// The registry (an mdoc's post-quantum COSE identifiers, #2687) and the
// post-quantum switch: two leaves, so this module still closes no cycle.
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');
import stsCrypto = require('../common/crypto');

// One credential configuration.
interface VciConfig {
  format: string;
  scope: string;
  issuerDid?: boolean;
  basedOn?: string;
  // One of `vc_agent.ts`'s two (#3028): `agent` or `delegation`.
  agent?: string;
}

interface VcConfigsDeps {
  log: { debug(message: string): void };
  config: { value(key: string): any };
}

const VCI_CONFIG_ID = 'IdentityCredential';

const VCI_VCT = 'urn:iya:sts:sd-jwt-vc:identity';

const VCI_SCOPE = 'identity_credential';

// ---------------------------------------------------------------------------
// A second credential format: jwt_vc_json (OID4VCI Appendix A.1.1).
//
// The same End-User facts, issued as a W3C Verifiable Credential secured as a
// JWT instead of as an SD-JWT VC. It is here because the two formats differ in
// the one way this workflow is about: jwt_vc_json has NO selective disclosure.
// The whole credentialSubject is in the JWT, so a holder presenting it hands
// over everything in it — there are no Disclosures to choose between, and the
// holder binding that an SD-JWT does with a Key Binding JWT is done instead by
// signing a Verifiable Presentation JWT around the credential.
//
// Everything else is deliberately identical: the same proof of possession, the
// same batch and deferred paths, the same response encryption, the same
// notification ids. Only the artefact at the end is a different shape.
// ---------------------------------------------------------------------------
const VCI_JWT_CONFIG_ID = 'IdentityCredentialJwtVcJson';

const VCI_JWT_SCOPE = 'identity_credential_jwt';

const VCI_JWT_TYPES = ['VerifiableCredential', 'IdentityCredential'];

const VCI_LDP_CONFIG_ID = 'IdentityCredentialLdpVc';

const VCI_LDP_SCOPE = 'identity_credential_ldp';

const VC_CONTEXT = 'https://www.w3.org/2018/credentials/v1';

// ---------------------------------------------------------------------------
// HOW A CONFIGURATION'S CREDENTIALS ARE BOUND TO THEIR HOLDER (#693 phase
// 2b). `key`, the default and what every configuration did until then: to
// the key the wallet's proof names, by its JWK (or by the did:jwk of it, for
// ldp_vc). `did`: to a did:jwk or did:key the PERSON proved with their wallet
// (oid4vc/siop.ts), named by the proof's `kid` — opt-in per configuration
// through `oid4vci.didHolderBinding`, because one DID in every credential
// makes them linkable. did:web is not among the methods: oid4vc/CLAUDE.md
// says why.
// ---------------------------------------------------------------------------
const HOLDER_BINDING_KEY = 'key';

const HOLDER_BINDING_DID = 'did';

// `cryptographic_binding_methods_supported` for a `did` configuration:
// OpenID4VCI 1.0 section 12.2.4's "did:" prefixed method names.
const DID_BINDING_METHODS = ['did:jwk', 'did:key'];

// Every credential this issuer offers, by credential_configuration_id — the
// one list the header argues for.
const VCI_CONFIGS: Record<string, VciConfig> = {};
VCI_CONFIGS[VCI_CONFIG_ID] = { format: 'dc+sd-jwt', scope: VCI_SCOPE };
VCI_CONFIGS[VCI_JWT_CONFIG_ID] = { format: 'jwt_vc_json',
                                   scope: VCI_JWT_SCOPE };
// The third format: a W3C credential secured by an EMBEDDED Data Integrity
// proof (bbs-2023) rather than by a JWS. This is the only one of the three that
// can carry BBS at all — the other two are JOSE-secured and BBS is not a JOSE
// alg — and it is the only one offering unlinkable selective disclosure: the
// holder derives a fresh proof per presentation instead of replaying the
// issuer's signature.
VCI_CONFIGS[VCI_LDP_CONFIG_ID] = { format: 'ldp_vc', scope: VCI_LDP_SCOPE };

// ---------------------------------------------------------------------------
// Two more configurations, identical to their siblings above except that the
// issuer names ITSELF by a did:web instead of by its https identifier. See
// vc_did.ts for what that DID is and what serves its document.
//
// Two configurations rather than one server-wide switch, and the reason is
// coverage: with a switch, a run exercises the DID route or the URL route but
// never both, and for dc+sd-jwt the URL route is the one the specification
// actually defines (/.well-known/jwt-vc-issuer). Offering both side by side
// lets one run cover both, lets a wallet SEE the difference in the metadata
// rather than being told out of band, and makes "which mechanism am I looking
// at" a choice the person driving the debugger makes deliberately.
//
// `issuerDid: true` is the whole of the difference. Everything else about these
// configurations — claims, proof types, batch, deferral, encryption — is
// inherited from the sibling, so there is no second definition to drift.
// ---------------------------------------------------------------------------
const VCI_DID_CONFIG_ID = 'IdentityCredentialDid';

const VCI_DID_SCOPE = 'identity_credential_did';

const VCI_LDP_DID_CONFIG_ID = 'IdentityCredentialLdpVcDid';

const VCI_LDP_DID_SCOPE = 'identity_credential_ldp_did';
VCI_CONFIGS[VCI_DID_CONFIG_ID] =
  { format: 'dc+sd-jwt', scope: VCI_DID_SCOPE, issuerDid: true,
    basedOn: VCI_CONFIG_ID };
VCI_CONFIGS[VCI_LDP_DID_CONFIG_ID] =
  { format: 'ldp_vc', scope: VCI_LDP_DID_SCOPE, issuerDid: true,
    basedOn: VCI_LDP_CONFIG_ID };

// An ISO mdoc (#1862). No `basedOn`: it is not a clone of a JOSE
// configuration, and a DID binding would replace the cose_key the
// format requires. Holder binding stays `key` even if this id is named
// in oid4vci.didHolderBinding.
const VCI_MDOC_CONFIG_ID = 'IdentityCredentialMdoc';

const VCI_MDOC_SCOPE = 'identity_credential_mdoc';
VCI_CONFIGS[VCI_MDOC_CONFIG_ID] =
  { format: 'mso_mdoc', scope: VCI_MDOC_SCOPE };

// An agent's credential and a delegation's (#3028, `vc_agent.ts`), offered
// where `oid4vci.agentCredentials` is on: `vciConfigIds()` leaves them out
// otherwise. No `basedOn`: they say other things than a person's credential.
VCI_CONFIGS.AgentCredential =
  { format: 'dc+sd-jwt', scope: 'agent_credential', agent: 'agent' };
VCI_CONFIGS.DelegationCredential =
  { format: 'dc+sd-jwt', scope: 'delegation_credential',
    agent: 'delegation' };

/**
 * Every credential this issuer offers, by `credential_configuration_id`: the
 * one list the credential endpoint, `authorization_details`, the offer builder,
 * the DID decision and the metadata all read.
 *
 * The bottom of the dependency graph (rule 2): it names the credentials without
 * knowing how any is built.
 */
class VcConfigs {
  /**
   * The SD-JWT VC (`dc+sd-jwt`) configuration's id, `IdentityCredential`.
   */
  static readonly VCI_CONFIG_ID = VCI_CONFIG_ID;
  /**
   * The `vct` of the SD-JWT VC this issuer offers.
   */
  static readonly VCI_VCT = VCI_VCT;
  /**
   * The scope that requests the SD-JWT VC.
   */
  static readonly VCI_SCOPE = VCI_SCOPE;
  /**
   * The `jwt_vc_json` configuration's id: the same facts as a W3C credential
   * secured as a JWT, with no selective disclosure.
   */
  static readonly VCI_JWT_CONFIG_ID = VCI_JWT_CONFIG_ID;
  /**
   * The scope that requests the `jwt_vc_json` credential.
   */
  static readonly VCI_JWT_SCOPE = VCI_JWT_SCOPE;
  /**
   * The `type` of the `jwt_vc_json` credential.
   */
  static readonly VCI_JWT_TYPES = VCI_JWT_TYPES;
  /**
   * The `ldp_vc` configuration's id: a W3C credential with an embedded Data
   * Integrity proof (bbs-2023).
   */
  static readonly VCI_LDP_CONFIG_ID = VCI_LDP_CONFIG_ID;
  /**
   * The scope that requests the `ldp_vc` credential.
   */
  static readonly VCI_LDP_SCOPE = VCI_LDP_SCOPE;
  /**
   * The id of the SD-JWT VC configuration whose issuer names itself by
   * `did:web`.
   */
  static readonly VCI_DID_CONFIG_ID = VCI_DID_CONFIG_ID;
  /**
   * The scope that requests the `did:web` SD-JWT VC.
   */
  static readonly VCI_DID_SCOPE = VCI_DID_SCOPE;
  /**
   * The id of the `ldp_vc` configuration whose issuer names itself by
   * `did:web`.
   */
  static readonly VCI_LDP_DID_CONFIG_ID = VCI_LDP_DID_CONFIG_ID;
  /**
   * The scope that requests the `did:web` `ldp_vc` credential.
   */
  static readonly VCI_LDP_DID_SCOPE = VCI_LDP_DID_SCOPE;
  /**
   * The `mso_mdoc` configuration's id (#1862).
   */
  static readonly VCI_MDOC_CONFIG_ID = VCI_MDOC_CONFIG_ID;
  /**
   * The scope that requests the `mso_mdoc` credential.
   */
  static readonly VCI_MDOC_SCOPE = VCI_MDOC_SCOPE;
  /**
   * The W3C Verifiable Credentials v1 `@context`.
   */
  static readonly VC_CONTEXT = VC_CONTEXT;
  /**
   * Every configuration, by id: its format, scope, whether the issuer is named
   * by DID, and the configuration it is based on.
   */
  static readonly VCI_CONFIGS = VCI_CONFIGS;
  /**
   * The holder binding every configuration has unless it is named in
   * `oid4vci.didHolderBinding`: to the key the proof names.
   */
  static readonly HOLDER_BINDING_KEY = HOLDER_BINDING_KEY;
  /**
   * The holder binding to a DID the person proved (#693).
   */
  static readonly HOLDER_BINDING_DID = HOLDER_BINDING_DID;
  /**
   * The `cryptographic_binding_methods_supported` of a configuration bound to
   * the person's DID: `did:jwk` and `did:key`.
   */
  static readonly DID_BINDING_METHODS = DID_BINDING_METHODS;

  /**
   * Builds the configuration reader from the logger and the settings.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcConfigsDeps) {
    deps.log.debug("Entering VcConfigs.constructor().");
    deps.log.debug("Leaving VcConfigs.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcConfigsDeps {
    helpers.log.debug("Entering VcConfigs.defaultDeps().");
    helpers.log.debug("Leaving VcConfigs.defaultDeps().");
    return { log: helpers.log, config: config };
  }

  // A FUNCTION rather than the constant this was, so that /admin/config can
  // change it and the next metadata document says so. Same for every
  // runtime-settable value in this service; the ones that are still constants
  // are the ones config.js marks restart-only.
  /**
   * Returns the authorization server the issuer metadata names
   * (`oid4vci.authorizationServer`), read each time so a change reaches the
   * next document.
   *
   * @returns the setting's value
   */
  vciAuthorizationServer(): any {
    const { log, config } = this.deps;
    log.debug("Entering VcConfigs.vciAuthorizationServer().");
    log.debug("Leaving VcConfigs.vciAuthorizationServer().");
    return config.value('oid4vci.authorizationServer');
  }

  // The most proofs this issuer will take in one Credential Request, and so
  // the most credentials it will return (OID4VCI section 14.6).
  /**
   * Returns the most proofs, and so credentials, one Credential Request may
   * carry (OID4VCI section 14.6).
   *
   * @returns the setting's value
   */
  vciBatchSize(): any {
    const { log, config } = this.deps;
    log.debug("Entering VcConfigs.vciBatchSize().");
    log.debug("Leaving VcConfigs.vciBatchSize().");
    return config.value('oid4vci.batchSize');
  }

  /**
   * Returns every configuration id this issuer offers.
   *
   * @returns the ids
   */
  vciConfigIds(): string[] {
    const { log, config } = this.deps;
    log.debug("Entering VcConfigs.vciConfigIds().");
    const agents = config.value('oid4vci.agentCredentials') === true;
    log.debug("Leaving VcConfigs.vciConfigIds().");
    return Object.keys(VCI_CONFIGS).filter(function (id: string): boolean {
      return agents || !VCI_CONFIGS[id].agent;
    });
  }

  /**
   * Which of the agent register's two credentials a configuration issues
   * (#3028), whether or not this realm offers it.
   *
   * @param configId - the configuration's id
   * @returns `agent`, `delegation`, or '' for a person's credential
   */
  vciAgentKindOf(configId: string): string {
    const { log } = this.deps;
    log.debug("Entering VcConfigs.vciAgentKindOf().");
    const c = VCI_CONFIGS[configId];
    log.debug("Leaving VcConfigs.vciAgentKindOf().");
    return (c && c.agent) || '';
  }

  /**
   * Returns a configuration's credential format.
   *
   * @param configId - the configuration's id
   * @returns the format, or '' for an unknown id
   */
  vciFormatOf(configId: string): string {
    const { log } = this.deps;
    log.debug("Entering VcConfigs.vciFormatOf().");
    const c = VCI_CONFIGS[configId];
    log.debug("Leaving VcConfigs.vciFormatOf().");
    return c ? c.format : '';
  }

  // Whether credentials from this configuration name the issuer by DID. Asked
  // by the credential builders and by the metadata, which must advertise the
  // same answer the credential will carry — an issuer whose metadata and
  // credentials disagree about who issued them is the bug this keeps in one
  // place.
  /**
   * Says whether credentials from a configuration name the issuer by DID — the
   * answer the credential builders and the metadata share.
   *
   * @param configId - the configuration's id
   * @returns true when the issuer is named by DID
   */
  vciUsesIssuerDid(configId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering VcConfigs.vciUsesIssuerDid().");
    const c = VCI_CONFIGS[configId];
    log.debug("Leaving VcConfigs.vciUsesIssuerDid().");
    return !!(c && c.issuerDid);
  }

  // HOW THIS CONFIGURATION BINDS ITS HOLDER (#693): `did` where
  // `oid4vci.didHolderBinding` names it, `key` otherwise — and for an id this
  // issuer does not offer. Read each time, so a change reaches the next
  // metadata document and the next Credential Request together.
  /**
   * Returns how a configuration's credentials are bound to their holder:
   * `did` (to a DID the person proved) where `oid4vci.didHolderBinding` names
   * it, `key` otherwise.
   *
   * @param configId - the configuration's id
   * @returns `key` or `did`
   */
  vciHolderBindingOf(configId: string): string {
    const { log, config } = this.deps;
    log.debug("Entering VcConfigs.vciHolderBindingOf().");
    const c = VCI_CONFIGS[configId];
    // An mdoc is bound to the COSE key in the Mobile Security Object
    // (#1862). Naming the configuration in oid4vci.didHolderBinding
    // does not replace that with a DID.
    // Nor is an agent's credential bound to a person's DID (#3028).
    if (c && (c.format === 'mso_mdoc' || c.agent)) {
      log.debug("Leaving VcConfigs.vciHolderBindingOf(). key.");
      return HOLDER_BINDING_KEY;
    }
    const named = [].concat(config.value('oid4vci.didHolderBinding') || [])
      .map(String);
    const out = c && named.indexOf(configId) >= 0
      ? HOLDER_BINDING_DID : HOLDER_BINDING_KEY;
    log.debug("Leaving VcConfigs.vciHolderBindingOf(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE ALGORITHMS A CREDENTIAL OF THIS CONFIGURATION MAY BE SIGNED WITH
  // (2026-10-16), the configured `oid4vci.credentialSigningAlgorithm` first:
  // what a person may choose on `/portal/wallet`, what the credential
  // endpoint honours, and what the metadata's
  // `credential_signing_alg_values_supported` says.
  //
  //   * dc+sd-jwt and jwt_vc_json: every JWS algorithm that setting allows
  //     (its `enumValues`, one list) — RFC 7518's RS, PS and ES, RFC 8812's
  //     ES256K, RFC 8037's EdDSA, and the post-quantum ML-DSA, SLH-DSA and
  //     composite drafts. SD-JWT VC and the VCDM's JWT form restrict none.
  //   * A configuration naming its issuer by DID: the configured algorithm
  //     and RS256 only, because the DID document publishes those two keys
  //     (`vc_did.ts`) and a credential signed with another would name a key
  //     its issuer's DID cannot resolve.
  //   * ldp_vc: bbs-2023, the one cryptosuite its issuance builds — the
  //     unlinkable derived proof a wallet sign-in rests on — or, in a realm
  //     on the pre-1.1 format, `iya-bbs-2023-legacy` (#1878).
  // ---------------------------------------------------------------------------
  /**
   * Returns the algorithms a configuration's credentials may be signed with,
   * the configured one first.
   *
   * @param configId - the configuration's id
   * @returns the algorithms, or [] for an unknown id
   */
  vciSigningAlgsFor(configId: string): string[] {
    const { log } = this.deps;
    log.debug("Entering VcConfigs.vciSigningAlgsFor().");
    const c = VCI_CONFIGS[configId];
    if (!c) {
      log.debug("Leaving VcConfigs.vciSigningAlgsFor(). Unknown.");
      return [];
    }
    if (c.format === 'mso_mdoc') {
      // COSE algorithm identifiers, as strings (#1862). The metadata
      // publishes them as numbers. Proof of the holder stays a JWT.
      //
      // A POST-QUANTUM MSO ALGORITHM ONLY WHERE `oid4vci.mdocSigningAlgorithm`
      // NAMES ONE (#2687, "offer off"), first, so an issuance no offer chose
      // for is signed in it; -7 and -9 stay after it, so a portal offer can
      // still give a stock ISO/IEC 18013-5 wallet an mdoc it verifies. Not
      // listed while `keys.postQuantumSigning` is off or the wallet
      // compatibility mode is on (#657), as a JOSE configuration's is not;
      // an issuance under the setting is then refused rather than signed
      // classically in its place (`vc_mdoc_issue.ts`, `signingRefusal()`).
      const chosen = String(this.deps.config.value(
        'oid4vci.mdocSigningAlgorithm') || 'ML-DSA-87');
      const row = algorithmRegistry.byId(chosen);
      const pq = row && row.pqc !== null &&
        algorithmRegistry.coseIds('cose.mdoc').indexOf(row.cose) >= 0
        ? row.cose : undefined;
      const offered = pq !== undefined && stsCrypto.postQuantumSigningOn() &&
        !VcAlgorithms.walletCompatibility();
      log.debug("Leaving VcConfigs.vciSigningAlgsFor(). COSE " +
                (offered ? pq + ', ' : '') + "-7 and -9.");
      return (offered ? [String(pq)] : []).concat(['-7', '-9']);
    }
    if (c.format === 'ldp_vc') {
      // A realm on the pre-1.1 format (`oid4vc.bbs2023LegacyFormat`, #1878)
      // names it by its own label: the old format is never advertised as
      // `bbs-2023`, which is the W3C cryptosuite's name.
      const legacy = !!this.deps.config.value('oid4vc.bbs2023LegacyFormat');
      log.debug("Leaving VcConfigs.vciSigningAlgsFor(). " +
                (legacy ? "The pre-1.1 format." : "bbs-2023."));
      return [legacy ? 'iya-bbs-2023-legacy' : 'bbs-2023'];
    }
    const configured = String(this.deps.config.value(
      'oid4vci.credentialSigningAlgorithm') || 'RS256');
    const row = (config.SETTINGS as any[]).filter(function (one: any) {
      return one && one.key === 'oid4vci.credentialSigningAlgorithm';
    })[0];
    const allowed: string[] = c.issuerDid ? ['RS256']
      : [].concat((row && row.enumValues) || []);
    // NOT ONE THE WALLET COMPATIBILITY MODE TURNS OFF (#657): a post-quantum
    // or composite algorithm is neither advertised nor offered while
    // `oid4vc.walletCompatibility` is on — the configured one included, which
    // then signs nothing (STS-VC-0152) — and none while keys.postQuantumSigning
    // is off, which the issuer metadata's own narrowing already said.
    // AND NO EdDSA A PORTAL OFFER MAY CHOOSE while `keys.eddsaSigning` is
    // off (#1292): the credential's key is found at `/oauth2/jwks`, which
    // then publishes no OKP key. The CONFIGURED algorithm stays, being the
    // operator's choice; the setting's row says not to make it EdDSA.
    // NOR ONE `keys.signingAlgorithms` LEAVES OUT (#2771), the configured one
    // included: the credential endpoint refuses it (STS-KEYS-0166).
    const eddsaOn = helpers.eddsaSigningOn();
    const out = VcAlgorithms.offered([configured].concat(
      allowed.filter(function (alg) {
        return alg !== configured;
      }))).filter(function (alg: string): boolean {
        return (alg === configured || eddsaOn ||
                !helpers.isEddsaJwsAlg(alg)) &&
          !VcAlgorithms.unlistedCause(alg);
      });
    log.debug("Leaving VcConfigs.vciSigningAlgsFor(). " + out.length + ".");
    return out;
  }

  // A credential_identifier is minted as "<configId>:<hash>", so the
  // configuration it belongs to is the part before the colon. Used to route a
  // section 8.2 identifier request to the right format.
  /**
   * Returns the configuration a `credential_identifier` belongs to: the part
   * before its first colon.
   *
   * @param identifier - the credential identifier
   * @returns the configuration's id, or '' when it names none
   */
  configIdOfIdentifier(identifier: unknown): string {
    const { log } = this.deps;
    log.debug("Entering VcConfigs.configIdOfIdentifier().");
    const prefix = String(identifier || '').split(':')[0];
    log.debug("Leaving VcConfigs.configIdOfIdentifier().");
    return VCI_CONFIGS[prefix] ? prefix : '';
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<VcConfigs>(
  'oid4vc/vc_configs',
  () => new VcConfigs(VcConfigs.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Every credential this OpenID4VCI issuer offers, by
 * `credential_configuration_id`.
 *
 * @namespace
 */
export = {
  VcConfigs: VcConfigs,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcConfigs): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  vciAuthorizationServer: slot.forward('vciAuthorizationServer'),
  VCI_CONFIG_ID: VcConfigs.VCI_CONFIG_ID,
  vciBatchSize: slot.forward('vciBatchSize'),
  VCI_VCT: VcConfigs.VCI_VCT,
  VCI_SCOPE: VcConfigs.VCI_SCOPE,
  VCI_JWT_CONFIG_ID: VcConfigs.VCI_JWT_CONFIG_ID,
  VCI_JWT_SCOPE: VcConfigs.VCI_JWT_SCOPE,
  VCI_JWT_TYPES: VcConfigs.VCI_JWT_TYPES,
  VCI_LDP_CONFIG_ID: VcConfigs.VCI_LDP_CONFIG_ID,
  VCI_LDP_SCOPE: VcConfigs.VCI_LDP_SCOPE,
  VCI_DID_CONFIG_ID: VcConfigs.VCI_DID_CONFIG_ID,
  VCI_DID_SCOPE: VcConfigs.VCI_DID_SCOPE,
  VCI_LDP_DID_CONFIG_ID: VcConfigs.VCI_LDP_DID_CONFIG_ID,
  VCI_LDP_DID_SCOPE: VcConfigs.VCI_LDP_DID_SCOPE,
  VCI_MDOC_CONFIG_ID: VcConfigs.VCI_MDOC_CONFIG_ID,
  VCI_MDOC_SCOPE: VcConfigs.VCI_MDOC_SCOPE,
  VC_CONTEXT: VcConfigs.VC_CONTEXT,
  VCI_CONFIGS: VcConfigs.VCI_CONFIGS,
  vciConfigIds: slot.forward('vciConfigIds'),
  vciAgentKindOf: slot.forward('vciAgentKindOf'),
  vciFormatOf: slot.forward('vciFormatOf'),
  vciUsesIssuerDid: slot.forward('vciUsesIssuerDid'),
  vciSigningAlgsFor: slot.forward('vciSigningAlgsFor'),
  vciHolderBindingOf: slot.forward('vciHolderBindingOf'),
  HOLDER_BINDING_KEY: VcConfigs.HOLDER_BINDING_KEY,
  HOLDER_BINDING_DID: VcConfigs.HOLDER_BINDING_DID,
  DID_BINDING_METHODS: VcConfigs.DID_BINDING_METHODS,
  configIdOfIdentifier: slot.forward('configIdOfIdentifier')
};
