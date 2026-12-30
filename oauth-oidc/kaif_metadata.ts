// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_metadata.ts
//
// ---------------------------------------------------------------------------
// THE KAIF ISSUER METADATA (#3625; draft-lundholm-kaif-00 section 3.6),
// `/.well-known/kaif-metadata.json`.
//
// EVERY MEMBER THE AUTHORIZATION SERVER METADATA ALSO HAS IS TAKEN FROM IT, so
// the two documents cannot disagree about an endpoint or a method. The paths
// are this service's own (rcbj, 2026-12-29): a KAIF client reads them here.
//
// IT SAYS WHAT THIS SERVICE DOES, NOT WHAT THE DRAFT'S EXAMPLE DOES: how a
// client authenticates follows oauth2.kaifClientAuthentication, STANDARD has a
// depth of 0 (section 4's table, against section 3.6's example), and no
// `revocation_propagation_sla_ms` is promised, since none is measured.
// `provision_endpoint` is this service's addition: the draft names no member
// for it.
//
// A library (rule 3): it registers no route.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import KaifRules = require('./kaif_rules');
import KaifSettings = require('./kaif_settings');

const log = bunyan.createLogger({
  name: 'sts-kaif-metadata',
  level: process.env.LOG_LEVEL || 'info'
});

type Json = any;

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

const SHARED = ['issuer', 'authorization_endpoint', 'token_endpoint',
  'introspection_endpoint', 'revocation_endpoint', 'jwks_uri'];

/**
 * Builds the KAIF issuer metadata.
 */
class KaifMetadata {
  /** The document's path, under the realm's base. */
  static readonly PATH = '/.well-known/kaif-metadata.json';

  /** The grant endpoint's path, under the realm's base (section 3.1). */
  static readonly PROVISION = '/provision';

  /**
   * The document of one realm.
   *
   * @param server - the realm's authorization server metadata
   * @param base - the realm's base URL
   * @param retentionDays - how long the audit log is kept
   * @returns the metadata
   */
  static document(server: Json, base: string, retentionDays: number): Json {
    log.debug("Entering KaifMetadata.document().");
    const out: Json = {};
    SHARED.forEach(function (name) {
      if (server[name] !== undefined) {
        out[name] = server[name];
      }
    });
    const listed: string[] = [].concat(
      server.token_endpoint_auth_methods_supported || []);
    const methods = KaifSettings.clientAuthenticates()
      ? listed.filter((one) => one !== 'none')
      : listed.filter((one) => one !== 'none').concat(['none']);
    out.provision_endpoint = base + KaifMetadata.PROVISION;
    out.supported_grant_types = [EXCHANGE];
    out.token_endpoint_auth_methods_supported = methods;
    out.token_endpoint_auth_methods = methods;
    out.response_types_supported = [].concat(
      server.response_types_supported || []);
    out.kaif = {
      authorization_tiers: KaifRules.TIERS.map((one) => ({
        tier: one.tier, min_value: one.min, max_value: one.max,
        token_ttl: one.ttl, max_delegation_depth: one.depth })),
      audit_log_retention_days: retentionDays
    };
    log.debug("Leaving KaifMetadata.document().");
    return out;
  }
}

export = KaifMetadata;
