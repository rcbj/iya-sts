// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: env/defaults.js
//
// ---------------------------------------------------------------------------
// THE DEFAULT APPCONFIG FILE. It is not selected with CONFIG_FILE and is not
// meant to be edited to configure a deployment — it is the BASE LAYER that the
// file CONFIG_FILE names is unioned on top of.
//
// Why it exists. Every value the shipped image runs on is written in a file
// an operator can read: common/config.js reads THIS file first and the
// operator's file over it, key by key, and the operator's value wins wherever
// the two overlap. So an operator's file may carry as few or as many keys as
// it likes, and a file which is not this service's at all — the parent
// project's in-process Kerberos jobs point CONFIG_FILE at the TEST suite's
// own config — still loads every module.
//
// IT IS NOT THE LAST WORD, SINCE 2026-11-16. Beneath it is the table's own
// default, in the image, so a copy of this file from an earlier release —
// an env/ directory mounted over the image's, say — cannot stop a newer image
// over a setting it does not carry. The start says so instead (STS-CORE-0177
// for a setting this file lacks, STS-CORE-0178 for one whose value here is
// not the image's default), and docs/v1.3.x/configuration.md says what to do.
//
// THE VALUES HERE ARE THE `dflt` COLUMN OF config.js's TABLE, and this file is
// GENERATED from it — do not hand-edit a value. Changing a default means
// changing the table, which is the one place that also carries the reasoning
// for what the default is; a value edited only here would disagree with what
// /admin/config reports as the default, with the OpenAPI document's `default`
// property, and with docs/v1.3.x/configuration.md's table, all three of which
// read the table.
//
// FOUR SETTINGS ARE DELIBERATELY ABSENT: global.https, oid4vp.walletUrl,
// krb5.serviceDomains and adminApi.audience are DERIVED from a neighbour (from
// oauth2.rfc9700 and oauth2.oauth21, from oid4vci.walletUrl, from krb5.realm,
// and from the public base URL or the listener's scheme, host and port). A
// literal here would freeze the derivation at whatever it evaluated to the day
// this file was written, so they resolve through their neighbour instead and
// are exempt from the startup refusal for that reason.
//
// See common/CLAUDE.md, and docs/v1.3.x/configuration.md's *Every setting*,
// which lists every setting, its environment variable and its default in one
// table.
// ---------------------------------------------------------------------------
var config = {
  // --- The log level ---------------------------------------------------
  mode: "development", // Mode
  logLevel: "info",    // Log level

  // --- Global ----------------------------------------------------------
  global: {
    host: "0.0.0.0",               // HTTP bind address; restart to apply
    port: 8081,                    // HTTP port; restart to apply
    domain: "example.com",         // Domain; restart to apply
    trustProxy: false,             // Trust forwarded headers
    edgeProxies: "",               // CDN edge addresses
    edgeSecret: "",                // CDN origin secret; restart to apply
    trustedProxies: "",            // Trusted proxy addresses
    proxyProtocol: "off",          // PROXY protocol on the TCP listeners; restart to apply
    proxyProtocolTimeoutMs: 30000, // PROXY protocol header timeout (ms)
    publicBaseUrl: "",             // Public base URL
    mtlsBaseUrl: "",               // Mutual TLS base URL
    corsOrigins: ""                // Origins treated as this service's own
  },

  // --- Custom listeners ------------------------------------------------
  listeners: {
    custom: "",         // The service's custom listeners
    realm: "",          // This realm's own listeners; restart to apply
    applications: "",   // Which application is on which listener
    adminOnMain: false  // Rescue: the console and the API on the main port; restart to apply
  },

  // --- HTTP connections ------------------------------------------------
  http: {
    keepAliveTimeoutS: 60,          // Idle connection kept for (s)
    headersTimeoutS: 0,             // Request header timeout (s)
    maxRequestsPerSocket: 0,        // Requests per connection
    maxConnections: 0,              // Open connections at most
    maxHeaderBytes: 65536,          // Request headers at most (bytes)
    http2: true,                    // Offer HTTP/2
    http2MaxConcurrentStreams: 100  // Streams per HTTP/2 connection
  },

  // --- Web security ----------------------------------------------------
  security: {
    fileRoots: "/etc/ssl,/etc/pki,/usr/share/ca-certificates,/usr/local/share/ca-certificates,/run/secrets,/var/run/secrets,/etc/sts", // Directories a named file may be read from; restart to apply
    allowUnscopedPeople: false,                                                                                                        // Let a person reach SCIM and Shared Signals with no role
    freeFormCredentials: "block",                                                                                                      // A credential in a relayed value
    passwordContextWords: "",                                                                                                          // Words a password may not contain
    outboundEmptyMeansAny: false,                                                                                                      // Read an empty host list as any host
    leavingNoticeTrustsOutboundHosts: false,                                                                                           // Skip the leaving notice for the hosts this service may dial
    leavingNoticeRemember: true,                                                                                                       // Let a person skip the leaving notice for a site they chose
    maskSensitiveValues: true,                                                                                                         // Mask sensitive values in the console and the portal
    publishBuildInfo: "auto",                                                                                                          // Show the exact build to people who are not administrators
    hstsPreload: false,                                                                                                                // Ask to be on the HSTS preload list
    rateLimitWindowS: 60,                                                                                                              // Rate-limit window (seconds)
    rateLimitPerIdentity: 5,                                                                                                           // Attempts per identity per window
    rateLimitPerAddress: 20,                                                                                                           // Attempts per address per window
    activationTtlMinutes: 1440,                                                                                                        // Activation link lifetime (minutes)
    passwordResetTtlMinutes: 60,                                                                                                       // Password reset link lifetime (minutes)
    passwordHashLogN: 15,                                                                                                              // Password hash cost (log2 of scrypt N)
    passwordHashR: 8                                                                                                                   // Password hash block size (scrypt r)
  },

  // --- Web security ----------------------------------------------------
  admin: {
    logBootstrapPassword: false,     // Log the generated bootstrap password
    allowDefaultUsername: false,     // Allow a default administrator name in product; restart to apply
    bootstrapUsername: "admin",      // Bootstrap administrator account; restart to apply
    bootstrapPassword: "",           // Bootstrap administrator password; restart to apply
    readGroup: "admin-read",         // Admin Read role
    writeGroup: "admin-write",       // Admin Write role
    securityGroup: "security-admin", // Security Administrator role
    dualControl: false,              // Two-person approval for high-risk acts
    dualControlLifetimeHours: 24,    // How long a held act waits for a second administrator (hours)
    openWhenEmpty: true              // Open until the bootstrap administrator signs in
  },

  // --- Web security ----------------------------------------------------
  oauth2: {
    allowConfidentialWithoutPkce: false,                                         // Let a confidential client omit PKCE
    httpSignatureAcceptedAlgorithms: "",                                         // HTTP signature algorithms accepted
    issuer: "",                                                                  // Issuer identifier
    rfc9700: false,                                                              // RFC 9700 mode; restart to apply
    allowImplicitTokenResponses: false,                                          // Allow token response types under RFC 9700
    dynamicRegistrationTokenResponseTypes: "",                                   // Token response types a self-registering client may enable
    oauth21: false,                                                              // OAuth 2.1 mode; restart to apply
    fapi: "off",                                                                 // FAPI profile; restart to apply
    fapiRequireMtls: false,                                                      // FAPI Advanced: require mutual TLS
    accessTokenSigningAlg: "ES384",                                              // Access token signing algorithm
    idTokenSigningAlg: "ES384",                                                  // Default ID Token signing algorithm
    accessTokenFormat: "jwt",                                                    // Access token format
    jarmResponseLifetimeS: 600,                                                  // JARM response lifetime (s)
    consentRequired: true,                                                       // Ask for consent
    refreshRequiresConsent: true,                                                // Refresh requires recorded consent
    delegatedPermissionsEnforced: false,                                         // Enforce delegated permissions
    revokeOnAuthorizationChange: "auto",                                         // Revoke tokens when an authorization is taken away
    tokenExchangeAudience: "authorization-server",                               // Audience of an assertion exchanged
    tokenExchangeKerberosInput: true,                                            // Accept a Kerberos token in a token exchange
    tokenExchangeKerberosOutput: false,                                          // Issue a Kerberos token from a token exchange
    tokenExchangeRefreshToken: "when-requested",                                 // Refresh token from a token exchange
    breakIdTokenNonce: false,                                                    // Break the ID Token nonce (development only)
    refreshIdleSeconds: 86400,                                                   // Refresh token idle timeout (s)
    revokeRefreshOnLogout: true,                                                 // Revoke refresh tokens on sign-out
    thirdPartyInitiatedLogin: false,                                             // Identity-provider-initiated sign-in (third-party login)
    spInitiatedSso: true,                                                        // Client-initiated sign-in
    launchWindowS: 300,                                                          // Launch window (seconds)
    eddsaCurve: "Ed25519",                                                       // EdDSA curve
    jwtBearerGrant: true,                                                        // JWT bearer authorization grant (RFC 7523 section 2.1)
    identityAssertionBinding: "auto",                                            // Bind identity assertions (ID-JAG) to a key
    actorProfile: "off",                                                         // Actors in identity assertions
    actorChainDepth: 4,                                                          // Most actors in one chain
    identityContinuation: "off",                                                 // Continue work at a further authorization server
    continuationHops: 16,                                                        // Most steps in a chain of continued work
    continuationFanOut: 0,                                                       // Most branches from one step of continued work
    continuationRate: 0,                                                         // Most continuations a minute
    continuationLifetimeS: 28800,                                                // Longest life of a chain of continued work (seconds)
    continuationRetryS: 60,                                                      // Repeat a lost continuation answer for (seconds)
    identityAssertionTrustPolicy: "off",                                         // Judge the issuers of identity assertions by a policy
    trustPolicyResolver: "",                                                     // DNS resolver for domain policies
    publicSuffixListUrl: "https://publicsuffix.org/list/public_suffix_list.dat", // Public suffix list address
    jwtBearerRequireRegisteredIssuer: true,                                      // Require a registered assertion issuer
    jwtBearerMaxLifetimeS: 300,                                                  // Longest assertion lifetime accepted (s)
    saml2BearerGrant: true,                                                      // SAML 2.0 bearer authorization grant (RFC 7522 section 2.1)
    saml2BearerRequireRegisteredIssuer: true,                                    // Require a registered SAML assertion issuer
    saml2BearerMaxLifetimeS: 300,                                                // Longest SAML assertion lifetime accepted (s)
    clientAssertionSkewS: 60,                                                    // Client assertion clock skew (s)
    clientAttestationTrustAnchors: "",                                           // Trusted client attesters: certificate anchors (PEM)
    clientAttestationTrustedKeys: "",                                            // Trusted client attesters: keys (JWKS)
    clientAttestationChallengeRequired: true,                                    // Require a server challenge in a client attestation PoP
    clientAttestationChallengeTtlS: 300,                                         // Client attestation challenge lifetime (s)
    clientAttestationChallengeCacheSize: 10000,                                  // Client attestation challenges held per realm
    clientAttestationMaxAgeS: 86400,                                             // Oldest client attestation accepted (s)
    clientAttestationPopMaxAgeS: 300,                                            // Oldest client attestation PoP accepted (s)
    fapiAllowClientAttestation: false,                                           // FAPI 2.0: accept client attestation (HAIP)
    assertionReplayCacheSize: 1000,                                              // Assertion replay cache size (per realm)
    dpopNonceRequired: false,                                                    // Require a DPoP server nonce
    dpopIatSkewS: 300,                                                           // DPoP proof iat window (s)
    dpopNonceTtlS: 300,                                                          // DPoP server nonce lifetime (s)
    dpopReplayCacheSize: 10000,                                                  // DPoP proof replay history size (per realm)
    dpopNonceCacheSize: 10000,                                                   // DPoP server nonces held (per realm)
    refreshTokenRotation: false,                                                 // Rotate refresh tokens
    refreshTokenRequireDpop: false,                                              // Require DPoP on refresh tokens
    refreshTokenRequireMtls: false,                                              // Require mutual TLS on refresh tokens
    httpSignatures: "off",                                                       // FAPI 2.0 HTTP Signatures at the resource servers
    httpSignatureMaxAgeS: 60,                                                    // Signed request age limit (s)
    httpSignatureResponseAlg: "ES256",                                           // Signed response algorithm
    accessTokenRequireDpop: false,                                               // Require DPoP for every access token
    accessTokenRequireMtls: false,                                               // Require mutual TLS for every access token
    openRegistration: false,                                                     // Open dynamic client registration (product mode)
    softwareStatementRequireTrustedIssuer: true,                                 // Refuse a software statement from an undeclared issuer
    softwareStatementOpensRegistration: true,                                    // A trusted software statement opens a closed registration endpoint
    softwareStatementRequired: false,                                            // Require a software statement on every registration
    softwareStatementLifetimeS: 31536000,                                        // Issued software statement lifetime (s)
    softwareStatementSigningAlg: "RS256",                                        // Issued software statement signing algorithm
    clientSecretOverlapS: 604800,                                                // Keep a rotated client secret working for (seconds)
    clientSecretsMax: 5,                                                         // Client secrets an application may hold
    clientSecretAutoRotate: "",                                                  // Rotate these clients' secrets automatically
    clientSecretAutoRotateDays: 30,                                              // Rotate a listed client's secret this many days ahead
    clientSecretExpiryWarningDays: 14,                                           // Warn about an expiring client secret this many days ahead
    clientSecretLifetimeDays: 365,                                               // Client secret lifetime (days)
    registeredClientIdPrefix: "sts-client-",                                     // Dynamically registered client_id prefix
    registeredClientIdBytes: 8,                                                  // Dynamically registered client_id random bytes
    registeredSecretBytes: 48,                                                   // Dynamically registered secret random bytes
    redeemedCodeCacheSize: 10000,                                                // Redeemed authorization codes remembered (per realm)
    codeReplayIdempotent: false,                                                 // Answer a repeated code redemption with the same tokens
    maxPendingTransactions: 500,                                                 // RFC 9700: remembered transactions (per realm)
    maxRefreshTokenFamilies: 2000,                                               // RFC 9700: remembered refresh tokens (per realm)
    maxOpaqueAccessTokens: 100000,                                               // Opaque access tokens remembered (per realm)
    allowUndeclaredGrants: false,                                                // Let a client with no grant list use any grant
    emptyResponseModesMeanAny: false,                                            // Let a client with no response mode list use any mode
    signedMetadataAlgorithm: "ES384",                                            // Algorithm signed_metadata is signed with
    accessTokenCertificateHeader: "x5u",                                         // Access token certificate header
    idTokenCertificateHeader: "x5u",                                             // ID Token certificate header
    refreshTokenCertificateHeader: "x5u",                                        // Refresh token certificate header
    userinfoCertificateHeader: "x5u",                                            // Signed UserInfo certificate header
    introspectionCertificateHeader: "x5u",                                       // JWT introspection response certificate header
    signedMetadataCertificateHeader: "x5u",                                      // signed_metadata certificate header
    signedMetadataCacheS: 60,                                                    // signed_metadata cache (s)
    maxSignedMetadataEntries: 64,                                                // signed_metadata cache entries
    basicAuthRealm: "sts",                                                       // Token endpoint Basic realm
    maxAuthorizationServerProfiles: 200,                                         // Named authorization servers (per realm)
    deviceAuthorization: false,                                                  // Device authorization grant (RFC 8628)
    deviceCodeLifetimeS: 600,                                                    // Device code lifetime (seconds)
    deviceCodeIntervalS: 5,                                                      // Device code polling interval (seconds)
    ciba: false,                                                                 // CIBA (backchannel authentication)
    cibaDefaultExpiryS: 120,                                                     // CIBA request lifetime (s)
    cibaMaxExpiryS: 600,                                                         // CIBA request longest lifetime (s)
    cibaIntervalS: 5,                                                            // CIBA poll interval (s)
    cibaMaxPendingPerPerson: 5,                                                  // CIBA requests waiting per person
    cibaMailPerson: false,                                                       // CIBA mails the person
    cibaNotifyTimeoutMs: 5000,                                                   // CIBA notification timeout (ms)
    cibaNotifyAttempts: 5,                                                       // CIBA notification attempts
    cibaNotifyBackoffMs: 2000,                                                   // CIBA notification backoff (ms)
    providerCommands: false,                                                     // OpenID Provider Commands
    commandAutomatic: true,                                                      // Automatic provider commands
    commandTokenTtlS: 120,                                                       // Command Token lifetime (s)
    commandAttempts: 5,                                                          // Command attempts
    commandTimeoutMs: 10000,                                                     // Command timeout (ms)
    commandBackoffMs: 2000,                                                      // Command backoff (ms)
    commandLeaseMs: 60000,                                                       // Command attempt lease (ms)
    commandRetentionS: 86400,                                                    // Command retention (s)
    commandMaxRows: 5000,                                                        // Command rows kept
    commandConcurrency: 8,                                                       // Commands in flight
    commandSummaryS: 60,                                                         // Command summary interval (s)
    commandSweepS: 15,                                                           // Command sweep interval (s)
    commandCallbackTtlS: 86400,                                                  // Command callback token lifetime (s)
    commandStreamIdleMs: 30000,                                                  // Tenant command stream idle timeout (ms)
    commandStreamResumes: 3,                                                     // Tenant command stream resumptions
    commandStreamMaxEvents: 1000000,                                             // Tenant command stream event cap
    commandMetadataMaxGroups: 200,                                               // Groups in a metadata command
    cibaNotifyRetentionS: 3600,                                                  // CIBA notification retention (s)
    cibaNotifyMaxRows: 2000,                                                     // CIBA notification rows kept
    cibaNotifyConcurrency: 8,                                                    // CIBA notifications in flight
    cibaNotifySummaryS: 60,                                                      // CIBA notification summary interval (s)
    cibaSweepS: 30,                                                              // CIBA sweep interval (s)
    maxRequestedClaims: 64,                                                      // Claims one claims request may name
    idaTrustFrameworks: "urn:sts:local",                                         // Identity Assurance trust frameworks
    idaAutomaticVerifications: true,                                             // Sign-ins record an identity verification
    idaEvidenceRetentionDays: 730,                                               // Keep identity-verification evidence for (days)
    accessTokenTtlS: 3600,                                                       // Access token lifetime (s)
    idTokenTtlS: 3600,                                                           // ID Token lifetime (s)
    refreshTokenTtlS: 86400,                                                     // Refresh token lifetime (s)
    maxAuthAgeS: 0,                                                              // Maximum authentication age (s)
    expiredTokenRetentionS: 86400,                                               // Keep an expired token on /admin/tokens for (seconds)
    accessTokenStatusListTtlS: 60,                                               // Access-token status list time to live (s)
    accessTokenStatusListLifetimeS: 3600,                                        // Access-token status list lifetime (s)
    accessTokenStatusListSigningAlg: "RS256",                                    // Access-token status list signing algorithm
    maxRevokedJtis: 100000,                                                      // Most revoked token ids kept per realm
    clockSkewS: 30,                                                              // Token clock skew (s)
    redirectUris: "",                                                            // Registered redirect URIs
    loopbackPortWildcard: true,                                                  // Loopback port wildcard
    refreshTokenSigningAlg: "access-token",                                      // Refresh token signing: algorithm (alg)
    refreshTokenEncryptionAlg: "A256KW",                                         // Refresh token encryption: key management (alg)
    refreshTokenEncryptionEnc: "A256GCM",                                        // Refresh token encryption: content (enc)
    sealOriginClients: false,                                                    // Seal the clients a token was issued from
    refreshTokenEncryptionKeyBits: 3072,                                         // Refresh token encryption: RSA key size (bits)
    refreshTokenEncryptionCurve: "P-384",                                        // Refresh token encryption: EC curve
    requireSignedRequestObject: false,                                           // Require a signed request object (RFC 9101)
    authorizationDetailsMaxEntries: 20,                                          // Most authorization_details entries in one request (RFC 9396)
    requestUriTimeoutMs: 5000,                                                   // request_uri fetch timeout (ms)
    requestUriMaxBytes: 65536,                                                   // request_uri largest response (bytes)
    requireRequestObjectType: false,                                             // Require typ oauth-authz-req+jwt on a request object
    requireRequestObjectIssuerAudience: false,                                   // Require iss and aud in a request object
    requestObjectJtiOnce: true,                                                  // A request object's jti is accepted once
    requestObjectJtiRetentionS: 3600,                                            // How long a request object's jti is kept without exp (s)
    clientJwksCacheS: 300,                                                       // Client jwks_uri cache (s)
    clientJwksRefetchS: 30,                                                      // Client jwks_uri refetch interval (s)
    clientIdMetadataDocuments: false,                                            // Accept Client ID Metadata Documents
    clientIdMetadataAllowed: "",                                                 // Accepted Client ID Metadata Documents
    clientIdMetadataAnyPublisher: false,                                         // Accept a Client ID Metadata Document from any publisher
    clientIdMetadataMinCacheS: 300,                                              // Least Client ID Metadata Document cache (s)
    clientIdMetadataMaxCacheS: 3600,                                             // Greatest Client ID Metadata Document cache (s)
    clientIdMetadataMaxBytes: 5120,                                              // Largest Client ID Metadata Document (bytes)
    clientIdMetadataMaxClients: 1000,                                            // Most clients registered from documents
    clientIdMetadataUnlistedPerMinute: 600,                                      // Documents of unlisted clients fetched per minute
    clientIdMetadataInternalAddresses: false,                                    // Fetch Client ID Metadata Documents from internal addresses
    clientIdMetadataSameOriginRedirects: false,                                  // Hold a document client's redirect URIs to its own origin
    clientIdMetadataRevokeOnRefusal: false,                                      // Revoke tokens when a client's document is refused
    clientIdMetadataReviewed: "",                                                // Reviewed publishers of Client ID Metadata Documents
    clientIdMetadataLogos: false,                                                // Show the logo of a reviewed document client
    clientIdMetadataService: false,                                              // Publish Client ID Metadata Documents for developers
    clientIdMetadataServiceDays: 30,                                             // How long a published development document lasts (days)
    requestUriFragmentCheck: true,                                               // Check a request_uri's SHA-256 fragment against its content
    requestUriCacheS: 0,                                                         // request_uri content cache (s)
    requestObjectEncryptionCurve: "P-256",                                       // Request object encryption: EC curve
    pushedAuthorizationRequests: true,                                           // Pushed authorization requests (RFC 9126)
    parRequestUriLifetimeS: 60,                                                  // Pushed request_uri lifetime (seconds)
    parMaxRequests: 10000,                                                       // Pushed requests held at once
    parMaxBodyBytes: 65536,                                                      // Largest pushed authorization request (bytes)
    parRequestsPerMinute: 600,                                                   // Pushed requests per client per window
    parAllowUnregisteredRedirectUris: false,                                     // Pushed requests may name an unregistered redirect_uri
    stepUpAcrValues: "",                                                         // Step-up: acr values this service's resource server requires
    stepUpMaxAgeS: -1,                                                           // Step-up: oldest authentication this service's resource server accepts (s)
    errorPageAutoRedirectS: 0,                                                   // Error page: continue to the client after (seconds)
    keyBinding: true,                                                            // OpenID Connect Key Binding
    undeclaredClientScopes: "openid",                                            // Scopes for a client that declares none
    enterpriseClaimsAlways: false,                                               // Enterprise Extensions claims in every ID Token
    claimsAggregation: true,                                                     // Claims aggregation
    didClaim: false,                                                             // The did claim
    claimsLocales: "en-US",                                                      // Claims languages
    sessionManagement: false,                                                    // OpenID Connect Session Management
    frontchannelLogout: true,                                                    // OpenID Connect Front-Channel Logout
    frontchannelLogoutWaitS: 3,                                                  // Front-channel logout: seconds before returning
    backchannelLogout: true,                                                     // OpenID Connect Back-Channel Logout
    backchannelLogoutOnExpiry: true,                                             // Back-channel logout on session expiry
    backchannelLogoutTokenTtlS: 120,                                             // Back-channel Logout Token lifetime (seconds)
    backchannelLogoutAttempts: 3,                                                // Back-channel logout delivery attempts
    backchannelLogoutTimeoutMs: 5000,                                            // Back-channel logout request timeout (ms)
    backchannelLogoutBackoffMs: 1000,                                            // Back-channel logout retry backoff (ms)
    backchannelLogoutLeaseMs: 60000,                                             // Back-channel logout attempt lease (ms)
    backchannelLogoutSweepS: 10,                                                 // Back-channel logout sweep interval (seconds)
    backchannelLogoutRetentionS: 86400,                                          // Back-channel logout delivery retention (seconds)
    backchannelLogoutMaxRows: 2000,                                              // Back-channel logout deliveries kept per realm
    backchannelLogoutConcurrency: 8,                                             // Back-channel logout sweep concurrency
    backchannelLogoutSummaryS: 60                                                // Back-channel logout summary interval (seconds)
  },

  // --- Federation ------------------------------------------------------
  federation: {
    allowUntypedLogoutToken: false,                                                                                                                                                                                                                                // Accept a partner's Logout Token with no explicit type
    maxPartnerAuthAgeS: 0,                                                                                                                                                                                                                                         // Oldest partner authentication accepted (s)
    allowAssertionWithoutAudience: false,                                                                                                                                                                                                                          // Accept an assertion that names no audience
    enabled: true,                                                                                                                                                                                                                                                 // Federation endpoints answer
    max: 50,                                                                                                                                                                                                                                                       // Relationships remembered
    usernamePrefix: "",                                                                                                                                                                                                                                            // Prefix for federated usernames
    loginButtons: true,                                                                                                                                                                                                                                            // Offer partners at the sign-in screen
    consumerProviders: false,                                                                                                                                                                                                                                      // Consumer and social identity providers
    connectRecentAuthMinutes: 10,                                                                                                                                                                                                                                  // Connecting a provider: how recent the sign-in must be (min)
    consumerProvisionCap: 10000,                                                                                                                                                                                                                                   // Consumer providers: accounts each may create
    outbound: true,                                                                                                                                                                                                                                                // Make back-channel requests to partners
    outboundTimeoutMs: 15000,                                                                                                                                                                                                                                      // Back-channel timeout (ms)
    outboundMaxSockets: 64,                                                                                                                                                                                                                                        // Outbound connections per destination
    outboundMaxTotalSockets: 1024,                                                                                                                                                                                                                                 // Outbound connections in all
    outboundDeadlineMs: 120000,                                                                                                                                                                                                                                    // Outbound overall deadline (ms)
    outboundConnectTimeoutMs: 10000,                                                                                                                                                                                                                               // Outbound connect timeout (ms)
    outboundAllowHttp: false,                                                                                                                                                                                                                                      // Allow http:// to a partner (development only)
    outboundSkipTlsVerification: false,                                                                                                                                                                                                                            // Skip TLS verification to a partner (development only)
    outboundCaFile: "",                                                                                                                                                                                                                                            // CA certificates for outbound requests
    requestTtlMin: 10,                                                                                                                                                                                                                                             // Outbound request lifetime (minutes)
    maxContexts: 500,                                                                                                                                                                                                                                              // Sign-ins in flight per realm
    maxApplicationLength: 256,                                                                                                                                                                                                                                     // Longest application a sign-in may name
    maxApplicationUse: 64,                                                                                                                                                                                                                                         // Per-application counters kept per relationship
    releaseIndexTtlMs: 5000,                                                                                                                                                                                                                                       // Release-policy index lifetime (ms)
    maxResponseBytes: 262144,                                                                                                                                                                                                                                      // Largest back-channel response (bytes)
    jwtAlgorithms: "RS256,RS384,RS512,PS256,PS384,PS512,ES256,ES384,ES512,ML-DSA-44,ML-DSA-65,ML-DSA-87,SLH-DSA-SHA2-128s,SLH-DSA-SHAKE-128s,ML-DSA-44-ES256,ML-DSA-65-ES256,ML-DSA-65-ES384,ML-DSA-87-ES384,ML-DSA-44-Ed25519,ML-DSA-65-Ed25519,ML-DSA-87-Ed448", // Algorithms accepted on a partner's JWT
    spNameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified",                                                                                                                                                                                       // NameIDFormat in this service's SP metadata
    atprotoPlcDirectory: "https://plc.directory",                                                                                                                                                                                                                  // PLC directory for Bluesky sign-ins
    encryptionKeyGraceS: 86400,                                                                                                                                                                                                                                    // Previous encryption key kept for (seconds)
    clientCertificateRenewDays: 30                                                                                                                                                                                                                                 // Renew a FAPI client certificate this many days before it expires
  },

  // --- Web security ----------------------------------------------------
  account: {
    writeWindowS: 600,           // Account write window (seconds)
    burstWindowS: 10,            // Account burst window (seconds)
    dormantAfterDays: 365,       // An account is dormant after (days without activity)
    disabledReviewAfterDays: 90, // A disabled account is reviewed after (days)
    deleteDormantAfterDays: 0,   // Delete a listed account after a further (days)
    deleteIncludes: ""           // The delete job may also delete
  },

  // --- Persistence -----------------------------------------------------
  persistence: {
    allowDefaultDatabasePassword: false,                   // Allow a default database password in product mode
    mode: "memory",                                        // Persistence mode; restart to apply
    sqlDialect: "native",                                  // Cluster SQL dialect; restart to apply
    metricsTimeoutMs: 5000,                                // Database metrics statement timeout (ms)
    blockReportMs: 5000,                                   // Blocked event loop report threshold (ms)
    atomicUnits: true,                                     // Roll back a failed operation as a whole
    unitDependencyWaitMs: 5000,                            // Wait for an operation this one changed after (ms)
    poolSize: 0,                                           // Database connections per process; restart to apply
    poolWaitMs: 5000,                                      // Wait for a database connection (ms); restart to apply
    connectTimeoutMs: 5000,                                // Database connect timeout (ms); restart to apply
    idleTimeoutMs: 30000,                                  // Idle database connection kept for (ms); restart to apply
    statementTimeoutMs: 300000,                            // Database statement timeout (ms); restart to apply
    dataDir: "./data",                                     // Data directory; restart to apply
    databaseUrl: "postgres://sts:sts@localhost:5432/sts",  // Database connection string; restart to apply
    databasePasswordProvider: "none",                      // Where the database password is read from; restart to apply
    databasePasswordRef: "",                               // The database password's location; restart to apply
    databasePasswordField: "databasePassword",             // The field the password is in; restart to apply
    databasePasswordVault: "",                             // Vault or Key Vault URL for the database password; restart to apply
    databasePasswordRegion: "",                            // AWS region for the database password; restart to apply
    databasePasswordToken: "",                             // Vault token for the database password; restart to apply
    databasePasswordWriteCredential: "",                   // Write credential for rotating the database password; restart to apply
    databasePasswordRefreshS: 3600,                        // Read the database password again every (seconds)
    databaseTlsRejectUnauthorized: true,                   // Verify the database certificate; restart to apply
    databaseTlsCaFile: "",                                 // Database CA certificate file; restart to apply
    databaseTlsClientCertFile: "",                         // Database client certificate file; restart to apply
    databaseTlsClientKeyFile: "",                          // Database client key file; restart to apply
    globalDatabaseUrl: "",                                 // Global tier database (writer); restart to apply
    globalDatabaseReadUrl: "",                             // Global tier database (this cell's replica); restart to apply
    globalDatabasePasswordProvider: "none",                // Where the global database password is read from; restart to apply
    globalDatabasePasswordRef: "",                         // The global database password's location; restart to apply
    globalDatabasePasswordField: "globalDatabasePassword", // The field the global database password is in; restart to apply
    globalDatabasePasswordRegion: "",                      // AWS region of the global database password; restart to apply
    writeDelay: 1500,                                      // Write delay (ms)
    realms: true,                                          // Persist the realm registry; restart to apply
    appconfig: true,                                       // Persist runtime setting changes; restart to apply
    minted: true,                                          // Persist sessions, tokens and the audit log; restart to apply
    mintedRetention: 604800000,                            // Minted state retention (ms)
    coordinate: true,                                      // Coordinate with other processes; restart to apply
    pollInterval: 5000,                                    // Change poll interval (ms)
    changeLogRetentionS: 3600                              // Change log retention (s)
  },

  // --- Web security ----------------------------------------------------
  authn: {
    sessionsEndedBefore: 0,              // Sessions started before this instant have ended (ms)
    allowOptionalSecondFactor: false,    // Let a person sign in without a second factor
    allowOptionalAttestedHardware: true, // Let a person sign in without a phishing-resistant hardware factor
    sessionSweepS: 30,                   // How often expired sessions are ended (seconds)
    cookieDomain: "",                    // Sign-on session cookie domain
    sessionLifetimeS: 3600,              // Session lifetime (seconds)
    deviceBoundSessions: false,          // Bind sessions to the browser's key (DBSC)
    deviceBoundCookieLifetimeS: 600,     // Bound cookie lifetime (seconds)
    deviceBoundIncludeSite: false,       // Scope a bound session to the registrable domain
    deviceBoundIssuanceWaitS: 60,        // How long issuance waits for a device binding (seconds)
    maxSessions: 100000,                 // Most sign-on sessions per realm
    maxSessionsPerSubject: 32,           // Most countable sessions per subject
    sessionShedPerSweep: 100,            // Own surplus sessions ended per sweep
    sessionWindow: "auto",               // Bounded session window; restart to apply
    sessionCacheEntries: 10000,          // Sessions one process holds
    sessionReadTimeoutMs: 2000,          // Session read timeout (milliseconds)
    pendingTtlS: 600,                    // How long a sign-in waits at the screen (seconds)
    mfaStepTtlS: 300,                    // How long a second-factor step waits (seconds)
    multipleAccounts: true,              // Several signed-in accounts in one browser
    maxBrowserAccounts: 10,              // Most accounts one browser remembers
    rememberedAccountDays: 30,           // How long a signed-out account is remembered (days)
    passwordAloneDoors: "",              // Password-only doors that accept a password alone
    unauthenticatedSessions: false       // Offer "Continue without signing in"
  },

  // --- Audit log -------------------------------------------------------
  audit: {
    allowPlainSyslog: false,       // Allow plain syslog audit export in product mode
    maxEvents: 5000,               // Maximum events held
    retentionDays: 0,              // Keep every event for (days)
    protocolCalls: true,           // Record protocol endpoint calls
    authenticationHistoryDays: 30  // Authentication history (days)
  },

  // --- CSP reports -----------------------------------------------------
  cspReports: {
    forwardUrl: ""  // Forward CSP violation reports to
  },

  // --- Malware scanning ------------------------------------------------
  malwareScan: {
    enabled: false,        // Scan files for malware
    url: "",               // ICAP service address
    timeoutMs: 30000,      // Scan timeout (milliseconds)
    concurrency: 8,        // Scans at once
    queueLimit: 64,        // Scans waiting
    caFile: "",            // CA file for an icaps service
    allowCleartext: false  // Allow plain ICAP in product mode
  },

  // --- Web security ----------------------------------------------------
  crypto: {
    allowCbcJwe: false,       // Allow JWE CBC-HMAC content encryption
    allowLegacyHashes: false  // Allow SHA-1 and MD5 where a protocol still uses them
  },

  // --- GNAP ------------------------------------------------------------
  gnap: {
    enabled: true,                                                         // Run the GNAP authorization server
    accessTokenFormat: "jwt-signed",                                       // Default access token format
    accessTokenSigningAlg: "default",                                      // JWT access token signing algorithm
    tokenFormats: "jwt-signed,jwt-encrypted,macaroon,biscuit,zcap",        // Token formats offered
    zcapCryptosuite: "eddsa-jcs-2022",                                     // ZCAP proof suite
    accessTokenLifetimeS: 3600,                                            // Access token lifetime (seconds)
    grantLifetimeS: 86400,                                                 // Grant lifetime (seconds)
    interactionLifetimeS: 600,                                             // Interaction lifetime (seconds)
    continueWaitS: 5,                                                      // Continuation wait (seconds)
    maxPolls: 60,                                                          // Polls allowed before too_many_attempts
    signatureMaxAgeS: 300,                                                 // Key proof freshness (seconds)
    replayCacheSize: 10000,                                                // Signature replay history size (per realm)
    interactionStartModes: "redirect,app,user_code,user_code_uri",         // Interaction start modes
    finishMethods: "redirect,push",                                        // Interaction finish methods
    keyProofs: "httpsig,mtls,jwsd,jws",                                    // Key proofing methods
    mtlsTrust: "auto",                                                     // Mutual TLS key proof trust
    subIdFormats: "opaque,iss_sub,email,account,uri,phone_number,aliases", // Subject identifier formats
    assertionFormats: "id_token,saml2",                                    // Subject assertion formats
    assertionMaxAgeS: 300,                                                 // Grace for an expired user assertion (seconds)
    keyRotation: true,                                                     // Allow access token key rotation
    tokenManagement: true,                                                 // Offer token management
    bearerTokens: true,                                                    // Issue bearer tokens on request
    durableTokens: false,                                                  // Mark access tokens durable
    revokeOnModify: true,                                                  // Revoke earlier tokens on modification
    instanceIds: true,                                                     // Issue instance identifiers
    unregisteredInstances: true,                                           // Accept unregistered instances of a registered client
    continueAfterApproval: true,                                           // Keep approved grants continuable
    consentRequired: true,                                                 // Ask the resource owner
    rememberApprovals: true,                                               // Remember approvals
    ownerApproval: false,                                                  // Approval by an absent resource owner
    ownerApprovalLifetimeS: 600,                                           // Time an absent owner has to answer
    ownerApprovalMaxPending: 5,                                            // Requests one person may have waiting
    userCodeLength: 8,                                                     // User code length
    unknownAccessReferences: "accept",                                     // Unregistered access references
    introspection: true,                                                   // Offer token introspection
    resourceRegistration: true,                                            // Offer resource set registration
    tokenDerivation: true,                                                 // Allow downstream token derivation
    maxDerivationDepth: 2,                                                 // Deepest derivation chain
    pushFinish: true,                                                      // Deliver push interaction finishes
    pushAllowHttp: false,                                                  // Allow http:// for push
    pushSkipTlsVerification: false,                                        // Skip TLS verification for push (development only)
    pushCaFile: "",                                                        // CA certificates for push
    pushAllowedHosts: "",                                                  // Push host allowlist
    pushTimeoutMs: 5000,                                                   // Push timeout (ms)
    jweEnc: "A256GCM",                                                     // jwt-encrypted content encryption
    accessTokenCertificateHeader: "x5u",                                   // JWT access token certificate header
    ownerLookupCacheS: 60,                                                 // Owner lookup cache (seconds)
    caepEvents: true,                                                      // Emit CAEP for grants and tokens
    scopedSignals: true                                                    // Scope a GNAP web application's streams
  },

  // --- XACML -----------------------------------------------------------
  xacml: {
    enforceAccess: true,                     // Decide access with policy
    accessPolicy: "access-control",          // Access policy name
    enabled: true,                           // XACML enabled
    maxPolicies: 200,                        // Policies the repository may hold
    maxApplicationPolicies: 500,             // Application policies the repository may hold
    returnPolicyIdList: false,               // Always return the applicable policy identifiers
    remotePeps: true,                        // Remote Policy Enforcement Points may register
    pepRequireCertificate: true,             // A registering PEP must present a client certificate
    pepAuthentication: "token",              // How a remote PEP authenticates
    pepPlainHttpProxyListeners: false,       // A remote PEP may define a plain-HTTP reverse-proxy listener
    pipMaxPerWindow: 600,                    // PIP queries one caller may make per rate-limit window
    pipMaxDesignators: 50,                   // Attributes one PIP query may ask about
    maxPeps: 50,                             // Remote PEPs the register may hold
    pepStaleAfterS: 300,                     // Seconds before a registered PEP is reported stale
    pepNotify: true,                         // Nudge a registered PEP when the repository changes
    pepNotifyAllowedHosts: "",               // Notify endpoint allowlist
    pepNotifyAllowHttp: false,               // Allow http:// for a nudge (retired, ignored)
    pepNotifySkipTlsVerification: false,     // Skip TLS verification for a nudge (retired, ignored)
    pepNotifyCaFile: "",                     // More CA certificates for a nudge
    pepNotifyTimeoutMs: 2000,                // Nudge timeout (ms)
    signalResponsePolicy: "signal-response", // The policy a received signal is answered with
    riskResponsePolicy: "risk-response",     // The policy a change of risk is answered with
    issuancePolicy: "role-issuance"          // The policy issuance decisions are made with
  },

  // --- Sign-in appearance ----------------------------------------------
  branding: {
    layout: "centered",         // Sign-in layout
    accentColor: "#12107c",     // Accent colour
    pageColor: "#f4f4f7",       // Page background colour
    cardColor: "#ffffff",       // Card colour
    textColor: "#222222",       // Text colour
    darkAccentColor: "#8b93e6", // Dark accent colour
    darkPageColor: "#121218",   // Dark page background colour
    darkCardColor: "#1e1e2a",   // Dark card colour
    darkTextColor: "#e8e8f2",   // Dark text colour
    displayName: "",            // Display name
    logoAlt: "",                // Logo alternative text
    logoLinkUrl: "",            // Logo link
    hideProduct: false,         // Hide the product
    logoMaxBytes: 262144        // Largest logo (bytes)
  },

  // --- Profile photos --------------------------------------------------
  profilePhoto: {
    selfService: true,       // People may set their own photo
    cacheFederated: true,    // Copy a federation partner's photo
    maxFileBytes: 5242880,   // Largest file a person may choose (bytes)
    maxStoredBytes: 1048576, // Largest photo kept (bytes)
    minPixels: 250,          // Shortest side of a person's photo (pixels)
    maxPixels: 4096          // Longest side of a photo (pixels)
  },

  // --- Web security ----------------------------------------------------
  oidcRp: {
    maxFlows: 200,           // Console and portal sign-ins in flight, per realm
    backChannelTimeoutS: 10, // Console and portal back-channel timeout (seconds)
    maxRedirectUris: 20,     // Most redirect URIs the console and portal clients may learn
    renewBeforeExpiryS: 60   // Console and portal token renewal lead time (seconds)
  },

  // --- Web security ----------------------------------------------------
  credentials: {
    factorScanLimit: 5000  // People read for the second-factor roster
  },

  // --- Second-factor requirement ---------------------------------------
  appPasswords: {
    enabled: true,    // Let people make app passwords
    maxPerPerson: 10  // App passwords per person
  },

  // --- TOTP MFA --------------------------------------------------------
  totp: {
    issuer: "",              // Authenticator app label
    algorithm: "SHA1",       // HMAC digest
    digits: 6,               // Digits in a code
    period: 30,              // Seconds in a step
    secretBytes: 20,         // Shared secret length (bytes)
    enrolmentTtlMinutes: 10  // Unconfirmed enrolment lifetime (minutes)
  },

  // --- OATH tokens -----------------------------------------------------
  hotp: {
    digits: 6,         // HOTP code length (digits)
    window: 10,        // HOTP look-ahead (codes)
    resyncWindow: 100  // HOTP resynchronisation window (codes)
  },

  // --- YubiKey OTP -----------------------------------------------------
  yubiotp: {
    offered: false,              // Offer YubiKey OTP enrolment
    ykval: false,                // Answer the YK-VAL 2.0 verify endpoint
    allowPlaintextImport: false  // Accept plaintext YubiKey OTP CSV files in product mode
  },

  // --- Backup codes ----------------------------------------------------
  backupCodes: {
    count: 10,        // Codes in a set
    length: 10,       // Characters in a code
    pendingTtlS: 900, // How long an unconfirmed set of recovery codes waits (seconds)
    groupSize: 5      // Characters between the dashes
  },

  // --- WebAuthn --------------------------------------------------------
  webauthn: {
    enabled: true,                                                       // Offer security keys (WebAuthn)
    rpName: "Iya-STS",                                                   // Relying party name
    rpId: "",                                                            // RP ID override
    allowedOrigins: "",                                                  // Allowed origins
    u2fAppIds: "",                                                       // Legacy U2F AppIDs
    algorithms: "ML-DSA-87,ML-DSA-65,ML-DSA-44,ES384,EdDSA,ES256,RS256", // Algorithms offered
    insecureAlgorithms: false,                                           // Use insecure algorithms (development only)
    pqcOnly: false,                                                      // Request post-quantum algorithms only
    pqcAlongsideClassical: false,                                        // Post-quantum passkey alongside a classical one
    postQuantumAllowCredentials: "narrow",                               // Passkeys a sign-in names where a post-quantum one is required
    clientLearning: false,                                               // Learn which clients cannot make an ML-DSA passkey
    clientLearningFailures: 3,                                           // Failures before a client is no longer offered ML-DSA
    clientLearningWindowHours: 168,                                      // Window the failures are counted in
    userVerification: "required",                                        // User verification
    attestation: "direct",                                               // Attestation conveyance
    attestationEnterpriseRpIds: "",                                      // Enterprise attestation RP IDs
    attestationPolicy: "by-mode",                                        // Attestation policy
    attestationTrustAnchors: "",                                         // Attestation trust anchors (PEM)
    attestationEvidenceTsaUrl: "",                                       // Passkey evidence timestamp authority URL
    attestationEvidenceTsaTrustAnchors: "",                              // Passkey evidence TSA trust anchors (PEM)
    attestationEvidenceHashAlgorithm: "sha256",                          // Passkey evidence hash-tree algorithm
    passkeyHistoryDays: 400,                                             // Passkey history kept (days)
    attestationAllowedAaguids: "",                                       // Allowed authenticator models (AAGUIDs)
    attestationMinCertificationLevel: "none",                            // Least FIDO certification level
    attestationRequireFips: false,                                       // Require a FIPS 140 certified model
    attestationAllowSafetynet: false,                                    // Trust android-safetynet attestation
    attestationAndroidSoftwareKeys: false,                               // Accept Android keys not enforced in the TEE
    timeoutMs: 60000,                                                    // Ceremony timeout (ms)
    authenticatorAttachment: "any",                                      // Authenticator attachment (CTAP)
    credProps: true,                                                     // Ask for the credProps extension
    primaryAllowed: true,                                                // Allow a passkey as a FIRST factor (passwordless)
    mfaAllowed: true,                                                    // Allow a passkey as a SECOND factor
    maxKeysPerPerson: 10                                                 // Keys per person
  },

  // --- Key material ----------------------------------------------------
  keys: {
    source: "auto",                              // Where signing keys come from; restart to apply
    plaintextRetention: "timed",                 // How long a decrypted private key is kept
    plaintextTtlS: 300,                          // Decrypted key idle timeout (seconds)
    dataKeyIdleS: 300,                           // Unused data encryption key dropped from memory after (seconds)
    caKeyIdleS: 60,                              // Unsealed certificate authority key kept for (seconds)
    secureHeapBytes: 67108864,                   // OpenSSL secure heap (bytes); restart to apply
    signerModel: "per-algorithm",                // Signer model
    credentialSigner: "dedicated",               // Credential signing key
    credentialSignerRotationIntervalDays: 365,   // Rotate the credential signing key every (days)
    encryptionKemAlgs: "",                       // Post-quantum / hybrid decryption keys
    encryptionKeyRotationIntervalDays: 180,      // Replace the request decryption keys every (days)
    encryptionKeyOverlapDays: 30,                // A replaced request decryption key still decrypts for (days)
    offerKemEncryption: false,                   // Offer post-quantum / hybrid encryption to clients
    postQuantumSigning: true,                    // Post-quantum signing
    storedCertificateRsaFloor: true,             // Hold a stored certificate to the RSA floors
    retainApplicationAssertionPrivateKey: false, // Keep an application assertion private key
    eddsaSigning: false,                         // EdDSA signing
    signingAlgorithms: "",                       // Signing algorithms this realm uses
    pqcOnly: false,                              // Sign post-quantum only
    acceptedSigningAlgorithms: "",               // JWS algorithms accepted
    jwksCertificateUrl: false,                   // Name a published key's certificates by URL
    kidFormat: "internal",                       // Signed token kid format
    kekProvider: "file",                         // Key-encryption key provider; restart to apply
    kekMaxAgeDays: 365,                          // Rotate a key-management key-encryption key after (days)
    kekTransitMount: "transit",                  // Transit engine mount; restart to apply
    kekFile: "/run/secrets/sts-kek",             // Key-encryption key file; restart to apply
    kekRef: "",                                  // Key-encryption key reference; restart to apply
    kekVault: "",                                // Vault or Key Vault URL; restart to apply
    vaultClientCert: "",                         // Client certificate for the secret store; restart to apply
    vaultClientKey: "",                          // Client key for the secret store; restart to apply
    vaultCaCert: "",                             // Trust anchor for the secret store; restart to apply
    vaultCertRole: "",                           // Certificate auth role; restart to apply
    vaultCertAuthMount: "cert",                  // Certificate auth mount path; restart to apply
    kekField: "value",                           // Vault secret field; restart to apply
    kekToken: "",                                // Vault token; restart to apply
    storeProbeTimeoutMs: 5000,                   // Secret store probe timeout (ms)
    storeTimeoutMs: 30000,                       // Secret store call timeout (ms)
    storeAttempts: 3,                            // Secret store attempts per call
    kekRegion: "",                               // AWS region; restart to apply
    pkcs11Module: "",                            // PKCS#11 module; restart to apply
    pkcs11Mechanism: "auto",                     // How the HSM wraps a data key; restart to apply
    pkcs11GenerateKey: false,                    // Make the HSM key on first use; restart to apply
    pkcs11Sessions: 4,                           // PKCS#11 sessions per process; restart to apply
    pkcs11TimeoutMs: 60000,                      // HSM operation timeout (ms); restart to apply
    pkcs11QueueLimit: 1000,                      // HSM operations waiting per token; restart to apply
    pkcs11PinProvider: "none",                   // Where the PKCS#11 PIN is read from; restart to apply
    pkcs11PinRef: "",                            // The PKCS#11 PIN's location; restart to apply
    pkcs11PinField: "",                          // The field the PKCS#11 PIN is in; restart to apply
    signingKeyStore: "software",                 // Where a realm's signing keys are made
    signingKeyToken: "",                         // The HSM token signing keys are made on; restart to apply
    pkcs11SynchronousSign: false,                // Allow blocking PKCS#11 calls
    pkcs11CompositeKeys: false,                  // Make composite keys in the HSM
    cellKekProvider: "none",                     // Where the cell key-encryption key is read from; restart to apply
    cellKekRef: "",                              // The cell key-encryption key's location; restart to apply
    cellKekField: "",                            // The field the cell key is in; restart to apply
    cellKekRegion: "",                           // AWS region of the cell key; restart to apply
    cellKekVault: "",                            // Key Vault URL of the cell key; restart to apply
    dataKeyRotationDays: 365,                    // Rotate every data encryption key after (days)
    directoryCipher: "aes-256-gcm",              // Cipher for data stored in the directory
    dataKeyActivationLeadSeconds: 300,           // A new data encryption key is used after (seconds)
    dataKeyMaxEncryptions: 2147483648,           // Most encryptions under one AES-GCM data encryption key
    dataKeyEncryptionBlock: 16384,               // Encryptions a process reserves at a time
    dataKeyRetireAfterDays: 7,                   // Keep a replaced data encryption key at least (days)
    previousKekProvider: "none",                 // Where the previous key-encryption key is read from; restart to apply
    previousKekRef: "",                          // The previous key-encryption key's location; restart to apply
    previousKekField: "",                        // The field the previous key is in; restart to apply
    previousKekRegion: "",                       // AWS region of the previous key; restart to apply
    previousKekVault: "",                        // Key Vault URL of the previous key; restart to apply
    previousCellKekProvider: "none",             // Where the previous cell key-encryption key is read from; restart to apply
    previousCellKekRef: "",                      // The previous cell key-encryption key's location; restart to apply
    previousCellKekField: "",                    // The field the previous cell key is in; restart to apply
    previousCellKekRegion: "",                   // AWS region of the previous cell key; restart to apply
    previousCellKekVault: ""                     // Key Vault URL of the previous cell key; restart to apply
  },

  // --- Signing algorithms ----------------------------------------------
  cose: {
    algorithms: "",         // COSE algorithms signed with
    acceptedAlgorithms: ""  // COSE algorithms accepted
  },

  // --- Signing algorithms ----------------------------------------------
  saml: {
    signatureAlgorithms: "",                           // XML algorithms signed with
    acceptedSignatureAlgorithms: "",                   // XML algorithms accepted
    acceptedDigestAlgorithms: "",                      // XML digests accepted
    clockSkewS: 0,                                     // Assertion clock skew (s)
    signatureAlgorithm: "rsa-sha256",                  // XML signature algorithm
    canonicalizationAlgorithm: "exclusive",            // XML canonicalization
    allowSha1Signatures: false,                        // Accept SHA-1 XML signatures
    xmlSignatureRsaExemptKeys: "",                     // RSA keys accepted under the XML signature floor
    xmlSignatureRsaHonourGrandfathered: false,         // Keep accepting RSA keys registered before the floor
    organizationName: "sts",                           // Metadata OrganizationName
    organizationDisplayName: "Security token service", // Metadata OrganizationDisplayName
    organizationUrl: ""                                // Metadata OrganizationURL
  },

  // --- Signing algorithms ----------------------------------------------
  vc: {
    cryptosuites: "",         // Data Integrity suites signed with
    acceptedCryptosuites: ""  // Data Integrity suites accepted
  },

  // --- Signing algorithms ----------------------------------------------
  pki: {
    acceptedSignatureAlgorithms: "",                                                                                                       // Certificate signatures accepted
    crlLifetimeMinutes: 60,                                                                                                                // How long a CRL claims to be fresh
    httpPort: 8082,                                                                                                                        // Plain-HTTP revocation listener port; restart to apply
    distributionBaseUrl: "",                                                                                                               // Base URL published in CRL and OCSP addresses
    distributionPort: 0,                                                                                                                   // Port published in HTTP CRL and OCSP addresses
    distributionLdapHost: "",                                                                                                              // Host published in ldap:// CRL addresses
    distributionLdapPort: 0,                                                                                                               // Port published in ldap:// CRL addresses
    publishCrlToDirectory: true,                                                                                                           // Publish every CRL into the embedded directory
    autoBuild: true,                                                                                                                       // Build the certificate authority at startup; restart to apply
    keyAlgorithm: "ec-p384",                                                                                                               // Default CA key algorithm
    signatureAlgorithm: "",                                                                                                                // Default CA signature algorithm
    alternativeKeyAlgorithm: "none",                                                                                                       // CA alternative (post-quantum) key algorithm
    sshUserCaOffered: true,                                                                                                                // Offer SSH user certificates
    sshUserCaAlgorithms: "ssh-mldsa-65,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512", // SSH user CA algorithms
    sshUserCaPqcOnly: false,                                                                                                               // SSH user certificates are post-quantum only
    sshUserCaPqcAlongsideClassical: false,                                                                                                 // SSH user certificates carry a post-quantum certificate too
    sshSoftwareLifetimeSeconds: 300,                                                                                                       // Longest SSH user certificate without hardware evidence (s)
    sshHardwareLifetimeSeconds: 3600,                                                                                                      // Longest SSH user certificate with hardware evidence (s)
    sshUserCertificateExtensions: "permit-X11-forwarding,permit-agent-forwarding,permit-port-forwarding,permit-pty,permit-user-rc",        // Extensions an SSH user certificate carries
    sshGroupPrincipals: "",                                                                                                                // Groups whose names may be SSH principals
    organisation: "iya-sts",                                                                                                               // Default organisation name (O=)
    personSelfService: true,                                                                                                               // Let a person issue their own signing key pair
    leafLifetimeDays: 365,                                                                                                                 // Default lifetime of an issued key pair (days)
    rootLifetimeYears: 0,                                                                                                                  // Root CA lifetime (years, 0 = the profile's)
    intermediateLifetimeYears: 0,                                                                                                          // Intermediate CA lifetime (years, 0 = the profile's)
    issuingLifetimeYears: 0,                                                                                                               // Issuing CA lifetime (years, 0 = the profile's)
    caRenewal: true,                                                                                                                       // Renew CA certificates before they expire
    rootRenewalLeadDays: 1095,                                                                                                             // Renew the Root this long before it expires (days)
    caRenewalLeadDays: 365,                                                                                                                // Renew an Intermediate or Issuing CA this long before it expires (days)
    caKeysInHsm: "auto",                                                                                                                   // Make the CA keys in the HSM
    hsmKeyDestroyGraceDays: 30,                                                                                                            // Destroy a superseded CA key in the HSM after this many days
    maxStoredObjects: 200,                                                                                                                 // Certificates and keys the workbench store keeps, per realm
    personSelfServicePerIdentity: 5,                                                                                                       // Self-issued key pairs one person may ask for per window
    personSelfServicePerAddress: 5,                                                                                                        // Self-issued key pairs one address may ask for per window
    personTlsClientCertificateMax: 5,                                                                                                      // TLS client certificates one person may hold
    personSshCertificateMax: 20,                                                                                                           // SSH user certificates one person may hold
    personSigningKeyMax: 5,                                                                                                                // Signing key pairs one person may hold per profile
    applicationTlsClientCertificateMax: 5,                                                                                                 // TLS client certificates one application may hold
    messageSigningCertificateMax: 5,                                                                                                       // Message-signing certificates one holder may hold
    pinnedSigners: false,                                                                                                                  // Sign with a pinned key pair
    pinnedSignerLeadMinutes: 1440,                                                                                                         // Publish a pinned key this long before it signs (minutes)
    pinnedSignerExpiryWarningDays: 30,                                                                                                     // Warn this long before a pinned key's certificate expires (days)
    revocationCheck: "auto",                                                                                                               // Revocation check on a presented certificate
    revocationRequireDistributionPoint: "auto",                                                                                            // Refuse a certificate whose issuer names no CRL and no OCSP responder
    revocationFetchTimeoutMs: 3000,                                                                                                        // CRL fetch timeout (milliseconds)
    revocationMaxCrlBytes: 1048576,                                                                                                        // Largest CRL fetched (bytes)
    revocationCrlCacheEntries: 256,                                                                                                        // Foreign CRLs kept in memory
    revocationCrlMaxAgeS: 3600,                                                                                                            // Longest a fetched CRL is believed (seconds)
    revocationFailureRetryS: 60,                                                                                                           // Wait before retrying a CRL that failed (seconds)
    revocationOcsp: "first",                                                                                                               // OCSP for a foreign certificate
    revocationOcspMaxAgeS: 3600,                                                                                                           // Longest an OCSP response is believed (seconds)
    revocationOcspRequireNonce: false,                                                                                                     // Refuse an OCSP response that does not echo the nonce
    revocationClockSkewS: 300,                                                                                                             // Clock skew allowed on CRL and OCSP freshness (seconds)
    revocationCrlIssuersFile: "",                                                                                                          // Certificates that may sign an indirect CRL
    revocationLdap: "ldaps",                                                                                                               // LDAP revocation addresses
    revocationInternalHosts: "",                                                                                                           // Internal hosts revocation may be fetched from
    revocationLdapCaFile: "",                                                                                                              // CA certificates for ldaps revocation directories
    revocationHttpsCaFile: "",                                                                                                             // CA certificates for https CRL and OCSP servers
    revocationLdapDirectory: "",                                                                                                           // Directory for CRL names relative to their issuer
    enrollmentMaxCertificatesPerEntry: 20,                                                                                                 // Enrolled certificates one entry may hold
    paranoid: "auto",                                                                                                                      // Paranoid PKI mode
    paranoidTlsClient: true,                                                                                                               // Paranoid: a client certificate at a TLS handshake
    paranoidTlsClientSelfSigned: true,                                                                                                     // Paranoid: a self-signed TLS client certificate a client registered
    paranoidOutboundTls: true,                                                                                                             // Paranoid: the server certificate of an outbound request
    paranoidJoseSigner: true,                                                                                                              // Paranoid: a JOSE signer's certificate chain
    paranoidSamlSigner: true,                                                                                                              // Paranoid: a SAML signer's certificate
    paranoidFederationPartner: true,                                                                                                       // Paranoid: a federation partner's signing certificate
    paranoidWsSecurityToken: true,                                                                                                         // Paranoid: a WS-Security X.509 token
    paranoidJoseBareKey: true,                                                                                                             // Paranoid: a bare JWK that carries an x5c
    paranoidEncryptionRecipient: true,                                                                                                     // Paranoid: an encryption recipient's certificate
    paranoidClientAttestation: true,                                                                                                       // Paranoid: an attestation-based client authentication chain
    paranoidWebauthnAttestation: true,                                                                                                     // Paranoid: a WebAuthn attestation chain
    paranoidDeviceAttestation: true,                                                                                                       // Paranoid: a device attestation chain
    paranoidSpiffeSvid: true,                                                                                                              // Paranoid: an X509-SVID presented to the SPIRE Server or Broker API
    paranoidSpiffeAttestation: true,                                                                                                       // Paranoid: a SPIFFE node attestor's certificate
    paranoidPkinit: true,                                                                                                                  // Paranoid: a PKINIT client certificate
    paranoidPivAttestation: true,                                                                                                          // Paranoid: a YubiKey PIV key attestation chain
    paranoidOpenpgpAttestation: true,                                                                                                      // Paranoid: a YubiKey OpenPGP key attestation chain
    paranoidPivCard: true,                                                                                                                 // Paranoid: an outside PIV or CAC card mapped by card UUID
    paranoidEnrollmentCredential: true,                                                                                                    // Paranoid: a certificate presented to enroll or renew
    paranoidVcKeyAttestation: true,                                                                                                        // Paranoid: an OpenID4VCI key attestation chain
    paranoidVcIssuer: true,                                                                                                                // Paranoid: a credential issuer's or status-list signer's certificate
    paranoidCellPeer: true,                                                                                                                // Paranoid: the other cell at the inter-cell channel
    paranoidCaImport: true,                                                                                                                // Paranoid: a CA or key pair an operator imports
    paranoidAnchorAdmission: true,                                                                                                         // Paranoid: admission to a truststore
    paranoidRevocationSigner: true,                                                                                                        // Paranoid: an OCSP responder or CRL signer
    paranoidFidoMds: true,                                                                                                                 // Paranoid: the FIDO Metadata Service BLOB signer
    paranoidPolicySigner: true,                                                                                                            // Paranoid: the signer of a policy export
    policyExportAlgorithm: "ES384",                                                                                                        // Policy export signing algorithm
    signerTrustAnchorsFile: "",                                                                                                            // Signer truststore: a PEM file of anchors and intermediates; restart to apply
    pinnedCertificateWarningDays: 30                                                                                                       // Pinned certificate expiry warning (days)
  },

  // --- Key material ----------------------------------------------------
  secrets: {
    allowLocalSecrets: false  // Allow local backend secrets in product mode; restart to apply
  },

  // --- Global ----------------------------------------------------------
  workers: {
    startTimeoutMs: 60000,                                                                 // Request worker start limit (ms); restart to apply
    giveUpRetryMs: 300000,                                                                 // Give-up retry wait (ms)
    requestCount: 1,                                                                       // Request worker threads; restart to apply
    heapLimitMb: 0,                                                                        // Heap limit per process (MiB); restart to apply
    startConcurrency: 0,                                                                   // Request workers starting at once; restart to apply
    dispatch: "*",                                                                         // Handled in a request worker; restart to apply
    fanout: "/scim,/xacml,/admin-api,/account-api",                                        // Dispatched paths with no session affinity; restart to apply
    surfaceCount: 0,                                                                       // Hosted-surface worker processes; restart to apply
    surfaces: "/admin,/portal",                                                            // Paths handled by the hosted-surface workers; restart to apply
    batch: "/scim,/admin/signals/receive,/portal/signals/receive,/report/signals/receive", // Batch traffic paths
    batchWorkerShare: 50,                                                                  // Share of workers batch traffic may use (%)
    batchConcurrency: 8,                                                                   // Batch requests in flight per lane worker
    batchQueueLimit: 5000,                                                                 // Batch requests waiting
    batchQueueTimeoutS: 60,                                                                // Longest a batch request waits (seconds)
    maxSockets: 64,                                                                        // Connections per request worker; restart to apply
    readYourWrite: "session",                                                              // Read-your-write across request workers
    readBarrierTimeoutMs: 30000,                                                           // Read barrier wait (ms)
    socketDir: ""                                                                          // Request worker socket directory; restart to apply
  },

  // --- Trust realms ----------------------------------------------------
  realms: {
    enabled: true,               // Trust realms enabled
    pathSegment: "realm",        // Realm path segment
    removalDeliveryTimeoutS: 10, // Realm removal: delivery wait (seconds)
    maxCount: 10                 // Maximum number of realms
  },

  // --- Devices ---------------------------------------------------------
  devices: {
    maxPerPerson: 20,                                                      // Devices one person may hold
    maxPerApplication: 1000,                                               // Devices one application may own
    maxKeysPerDevice: 10,                                                  // Keys one device may hold
    eventsKept: 5000,                                                      // Device events kept for monitoring
    complianceFeedMaxReports: 500,                                         // Compliance reports per feed request
    challengeTtlSeconds: 300,                                              // Enrolment challenge lifetime (seconds)
    maxChallenges: 10000,                                                  // Enrolment challenges held
    androidAttestationTrustAnchors: "",                                    // Android Key Attestation roots (PEM)
    androidMinimumSecurityLevel: "trusted-environment",                    // Android Key Attestation: least security level
    androidStatusUrl: "https://android.googleapis.com/attestation/status", // Android attestation status list address
    androidStatusRefreshS: 86400,                                          // Download the Android status list every (seconds)
    androidStatusMaxBytes: 16777216,                                       // Largest Android status list (bytes)
    androidStatusStaleHours: 48,                                           // Android status list is stale after (hours)
    androidRevocationRequired: false,                                      // An Android attestation needs a current status list
    appleAppAttestTrustAnchors: "",                                        // Apple App Attest root (PEM)
    appleAppAttestAppIds: "",                                              // Apple App Attest app identifiers
    appleAppAttestAllowDevelopment: false,                                 // Apple App Attest: accept the development environment
    tpmTrustAnchors: "",                                                   // TPM attestation roots (PEM)
    lastUsedResolutionSeconds: 60,                                         // Last-used resolution (seconds)
    expectRegistered: false,                                               // Expect every person to sign in from a registered device
    requireCompliantDevice: false,                                         // Require a compliant registered device
    requireCompliantDeviceForAdmin: "auto",                                // Administrators need a compliant registered device
    adminRequirementArmAfterDays: 0,                                       // Arm the administrators' device requirement after (days)
    compliantDeviceAttested: false,                                        // A compliant device must also be attested
    refuseCompromised: true,                                               // Refuse a compromised device
    browserDevices: true,                                                  // Remembered browsers
    browserTokenLifetimeDays: 180,                                         // Remembered browser cookie lifetime (days)
    browserReissueGraceSeconds: 60,                                        // Remembered browser: previous token accepted for (seconds)
    browserTokenCertificateHeader: "x5u"                                   // Remembered browser token certificate header
  },

  // --- Hardware tokens -------------------------------------------------
  hardwareTokens: {
    offered: true,               // Offer hardware tokens
    hardwareClaims: "inference"  // What earns a hardware-key claim
  },

  // --- OATH tokens -----------------------------------------------------
  pskc: {
    allowPlaintextImport: false  // Accept plaintext PSKC seed files in product mode
  },

  // --- PIV -------------------------------------------------------------
  piv: {
    offered: true,                                                             // Offer PIV certificates
    attestationAnchors: "",                                                    // PIV attestation roots (PEM)
    requireAttestation: false,                                                 // Require a PIV attestation for the PIV profiles
    pinPolicy: "any",                                                          // Weakest PIN policy an attested PIV key may have
    touchPolicy: "any",                                                        // Weakest touch policy an attested PIV key may have
    cardAuthSignIn: false,                                                     // Let a piv-card-auth certificate sign in
    keyEscrow: false,                                                          // Escrow piv-key-management keys
    externalIssuers: "",                                                       // Outside PIV or CAC issuing CAs mapped by card UUID (PEM)
    externalPolicyOids: "2.16.840.1.101.3.2.1.3.13,2.16.840.1.101.3.2.1.3.18"  // PIV Authentication policies an outside card must assert
  },

  // --- OpenPGP ---------------------------------------------------------
  openpgp: {
    offered: true,                                                                                                                                                                                                                                                                                                                                  // Offer OpenPGP keys
    wkd: false,                                                                                                                                                                                                                                                                                                                                     // Publish keys in the Web Key Directory
    wkdDomains: "",                                                                                                                                                                                                                                                                                                                                 // Mail domains the Web Key Directory serves
    challengeLifetimeS: 600,                                                                                                                                                                                                                                                                                                                        // Registration challenge lifetime (seconds)
    signatureSkewS: 300,                                                                                                                                                                                                                                                                                                                            // Proof signature clock skew (seconds)
    algorithms: "ML-DSA-65+Ed25519,ML-DSA-87+Ed448,SLH-DSA-SHAKE-128s,SLH-DSA-SHAKE-128f,SLH-DSA-SHAKE-256s,ML-KEM-768+X25519,ML-KEM-1024+X448,ed25519,ed448,eddsaLegacy/ed25519Legacy,ecdsa/nistP256,ecdsa/nistP384,ecdsa/nistP521,rsaSign,rsaEncryptSign,x25519,x448,ecdh/curve25519Legacy,ecdh/nistP256,ecdh/nistP384,ecdh/nistP521,rsaEncrypt", // Algorithms accepted
    requireAttestation: false,                                                                                                                                                                                                                                                                                                                      // Require a device attestation for OpenPGP keys
    attestationAnchors: "",                                                                                                                                                                                                                                                                                                                         // OpenPGP attestation roots (PEM)
    pqcOnly: false,                                                                                                                                                                                                                                                                                                                                 // Register post-quantum keys only
    pqcAlongsideClassical: false,                                                                                                                                                                                                                                                                                                                   // Post-quantum key alongside a classical one
    minRsaBits: 3072                                                                                                                                                                                                                                                                                                                                // Smallest RSA OpenPGP key
  },

  // --- ACME ------------------------------------------------------------
  acme: {
    enabled: true,                                                                                                                                 // Run the ACME server
    allowedProfiles: "tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon", // Certificate profiles ACME may issue
    defaultProfile: "tls-client",                                                                                                                  // Profile when an order names none
    certificateLifetimeDays: 90,                                                                                                                   // Certificate lifetime (days)
    maxRequestBytes: 65536,                                                                                                                        // Largest request body (bytes)
    attemptsPerIdentity: 30,                                                                                                                       // Failed requests per account a window
    attemptsPerAddress: 120,                                                                                                                       // Failed requests per address a window
    nonceLifetimeS: 300,                                                                                                                           // Replay nonce lifetime (seconds)
    maxSpentNonces: 10000,                                                                                                                         // Spent nonce history size (per realm)
    orderLifetimeS: 86400,                                                                                                                         // Order lifetime (seconds)
    eabLifetimeS: 604800                                                                                                                           // External account binding key lifetime (seconds)
  },

  // --- EST -------------------------------------------------------------
  est: {
    enabled: true,                                                                                                                                        // Run the EST server
    allowedProfiles: "tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon,device", // Certificate profiles EST may issue
    defaultProfile: "tls-client",                                                                                                                         // Profile at the unlabelled path
    certificateLifetimeDays: 365,                                                                                                                         // Certificate lifetime (days)
    maxRequestBytes: 65536,                                                                                                                               // Largest request body (bytes)
    attemptsPerIdentity: 10,                                                                                                                              // Failed requests per identity a window
    attemptsPerAddress: 60,                                                                                                                               // Failed requests per address a window
    basicAuthentication: true,                                                                                                                            // Accept HTTP Basic
    certificateAuthentication: true,                                                                                                                      // Accept a TLS client certificate
    serverKeyGeneration: true                                                                                                                             // Offer /serverkeygen
  },

  // --- SCEP ------------------------------------------------------------
  scep: {
    enabled: true,                                                                                                                                        // Run the SCEP server
    allowInProduct: false,                                                                                                                                // Answer SCEP in product
    allowedProfiles: "tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon,device", // Certificate profiles SCEP may issue
    defaultProfile: "tls-client",                                                                                                                         // Profile a new challenge defaults to
    certificateLifetimeDays: 365,                                                                                                                         // Certificate lifetime (days)
    maxRequestBytes: 262144,                                                                                                                              // Largest PKIOperation message (bytes)
    attemptsPerIdentity: 10,                                                                                                                              // Failed requests per challenge a window
    attemptsPerAddress: 60,                                                                                                                               // Failed requests per address a window
    challengeLifetimeS: 3600                                                                                                                              // Challenge password lifetime (seconds)
  },

  // --- Management API --------------------------------------------------
  adminApi: {
    authRequired: true,         // Require an access token on /admin-api
    clientSecret: "",           // The management API client's secret; restart to apply
    programWritesPerSubject: 0, // Management API writes per program per window
    writeWindowS: 600,          // Management API write window (seconds)
    burstWindowS: 10            // Management API burst window (seconds)
  },

  // --- Protocol debugger -----------------------------------------------
  debugger: {
    enabled: "auto",                         // Embed the protocol debugger; restart to apply
    port: 8444,                              // Debugger listener port; restart to apply
    publicBaseUrl: "",                       // Debugger public base URL; restart to apply
    uiDirectory: "debugger/embedded/ui",     // Built debugger UI; restart to apply
    apiDirectory: "debugger/embedded/api",   // Built debugger api; restart to apply
    allowedDestinations: "",                 // Extra destinations the api may dial in product mode; restart to apply
    startTimeoutS: 30,                       // Seconds the api process has to start
    restartLimit: 5,                         // Failed starts before the api is given up on
    proxyTimeoutS: 120,                      // Seconds an /api call may take
    maxRequestBytes: 5242880,                // Largest /api request body
    disableOptionalClientCertificate: false, // Debugger: do not ask for a client certificate
    requireClientCertificate: false          // Debugger: require a client certificate
  },

  // --- Applications ----------------------------------------------------
  applications: {
    max: 500,             // Applications remembered
    tokenEndsMax: 100000, // Records of ended tokens held
    seedInternal: true    // Seed the console and this API as applications; restart to apply
  },

  // --- Applications ----------------------------------------------------
  portal: {
    applicationScanLimit: 1000  // Applications the user portal evaluates for one person
  },

  // --- SAML 2.0 assertions ---------------------------------------------
  saml2: {
    signatureAlgorithm: "",                                                // XML signature algorithm
    xmlComposites: "",                                                     // Composite XML algorithms (provisional)
    assertionLifetimeMin: 60,                                              // Assertion lifetime (minutes)
    publishAlgorithmSupport: true,                                         // Publish algorithm support in metadata
    signAssertion: true,                                                   // Sign the assertion
    signResponse: true,                                                    // Sign the response
    nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", // Default NameID format
    artifactTtlS: 300,                                                     // Artifact lifetime (seconds)
    encryptAssertion: false,                                               // Encrypt the assertion
    encryptionAlgorithm: "aes256-gcm",                                     // Encryption algorithm
    keyTransportAlgorithm: "rsa-oaep-mgf1p",                               // Key transport algorithm
    encryptLogoutNameId: false,                                            // Encrypt the NameID in a LogoutRequest
    autocreateApplications: true,                                          // Register a service provider on sight
    requireSignedAuthnRequests: "auto",                                    // Require signed requests from service providers
    idpInitiatedSso: false,                                                // Identity-provider-initiated sign-in
    spInitiatedSso: true,                                                  // Service-provider-initiated sign-in
    defaultSingleLogoutService: "",                                        // Fallback logout return address
    requestTtlMin: 10,                                                     // Held AuthnRequest lifetime (minutes)
    maxArtifacts: 10000,                                                   // Unresolved artifacts kept
    redirectWarnLength: 8000,                                              // Redirect-binding length warning (characters)
    spMetadataMaxBytes: 524288,                                            // Largest SP metadata document fetched (bytes)
    spMetadataRefresh: true,                                               // Refresh stale SP metadata in the background
    spMetadataRefreshIntervalS: 300,                                       // Metadata refresher interval (seconds)
    metadataTrustAnchors: "",                                              // Metadata signing trust anchors
    mdqBaseUrl: "",                                                        // Metadata Query (MDQ) responder
    mdqImportWithoutAnchors: false                                         // Allow an MDQ import with no trust anchor (product mode)
  },

  // --- SAML 1.1 assertions ---------------------------------------------
  saml11: {
    signatureAlgorithm: "",                                                // XML signature algorithm
    xmlComposites: "",                                                     // Composite XML algorithms (provisional)
    assertionLifetimeMin: 60,                                              // Assertion lifetime (minutes)
    signAssertion: true,                                                   // Sign the assertion
    signResponse: true,                                                    // Sign the response
    nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", // Default NameIdentifier format
    defaultProfile: "post",                                                // Default browser profile
    doNotCacheCondition: false,                                            // Mark a Browser/POST assertion DoNotCache
    artifactTtlS: 300,                                                     // Artifact lifetime (seconds)
    autocreateApplications: true,                                          // Register relying parties on sight
    idpInitiatedSso: false,                                                // Identity-provider-initiated sign-in
    spInitiatedSso: true,                                                  // Service-provider-initiated sign-in
    requestTtlMin: 10,                                                     // Held flow lifetime (minutes)
    assertionCacheMax: 500,                                                // Assertions kept for AssertionIDReference
    assertionCacheTtlS: 3600,                                              // Kept assertion lifetime without NotOnOrAfter (seconds)
    maxArtifacts: 10000                                                    // Unresolved artifacts kept
  },

  // --- WS-Trust --------------------------------------------------------
  wstrust: {
    signatureAlgorithm: "",                       // XML signature algorithm
    xmlComposites: "",                            // Composite XML algorithms (provisional)
    tokenLifetimeMin: 60,                         // Token lifetime (minutes)
    maxTokenLifetimeMin: 1440,                    // Longest lifetime a request may ask for (minutes)
    jwtAlgorithm: "ES384",                        // JWT signature algorithm
    jwtCertificateHeader: "x5u",                  // JWT certificate header
    acceptClientCertificate: true,                // Accept the TLS client certificate as the requester's credential
    acceptKerberos: true,                         // Accept a Kerberos token
    issueKerberos: false,                         // Issue Kerberos tokens
    encryptRequest: false,                        // Require the named elements of a request encrypted
    acceptEncryptedElements: false,               // Accept encrypted elements no map names
    advertiseEndpointIdentity: false,             // Advertise the encryption certificate as each port's identity
    encryptResponse: false,                       // Encrypt the named elements of a response
    encryptionAlgorithm: "aes256-gcm",            // Response encryption algorithm
    keyTransportAlgorithm: "rsa-oaep-mgf1p",      // Response key transport algorithm
    signRequest: false,                           // Require a request signed
    signResponse: false,                          // Sign a response
    responseProtectionOrder: "sign-then-encrypt", // Response protection order
    encryptSignature: false,                      // Encrypt a response's signature
    recipientIgnoresKeyUsage: false               // Encrypt a response to a certificate whatever its keyUsage
  },

  // --- WS-Federation ---------------------------------------------------
  wsfed: {
    signatureAlgorithm: "",   // XML signature algorithm
    xmlComposites: "",        // Composite XML algorithms (provisional)
    idpInitiatedSso: false,   // Identity-provider-initiated sign-in
    spInitiatedSso: true,     // Relying-party-initiated sign-in
    assertionLifetimeMin: 60  // Assertion lifetime (minutes)
  },

  // --- TLS -------------------------------------------------------------
  tls: {
    trustIssuedClientCertificates: true,                                                                                                                                                                                                                                                                       // Trust TLS client certificates issued on the user portal; restart to apply
    trustedProxyCertificates: "",                                                                                                                                                                                                                                                                              // TLS-terminating proxies' client certificates (SHA-256)
    trustedProxyAddresses: "",                                                                                                                                                                                                                                                                                 // TLS-terminating proxies' addresses
    hostnames: "localhost,sts,sts-mock,sts.example.com",                                                                                                                                                                                                                                                       // Certificate hostnames; restart to apply
    ips: "127.0.0.1",                                                                                                                                                                                                                                                                                          // Certificate IP addresses; restart to apply
    certificateAlgorithms: "rsa",                                                                                                                                                                                                                                                                              // Server certificate algorithms; restart to apply
    certificateFile: "",                                                                                                                                                                                                                                                                                       // Server certificate file; restart to apply
    keyFile: "",                                                                                                                                                                                                                                                                                               // Server private key file; restart to apply
    minVersion: "TLSv1.2",                                                                                                                                                                                                                                                                                     // Minimum TLS version; restart to apply
    ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",                                                                                                                                                                            // TLS 1.2 cipher list; restart to apply
    groups: "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:P-256 / X448:P-384:P-521",                                                                                                                                                                                                           // TLS key-exchange groups; restart to apply
    signatureAlgorithms: "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512", // TLS signature algorithms; restart to apply
    disableTls12: true,                                                                                                                                                                                                                                                                                        // Disable TLS 1.2
    tls13CipherSuites: "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256",                                                                                                                                                                                                           // TLS 1.3 cipher suites
    pqcOnly: false,                                                                                                                                                                                                                                                                                            // Post-quantum safe only
    mainPortDisableOptionalClientCertificate: false,                                                                                                                                                                                                                                                           // Main port: do not ask for a client certificate
    mainPortRequireClientCertificate: false,                                                                                                                                                                                                                                                                   // Main port: require a client certificate
    sessionTicketRotationS: 3600,                                                                                                                                                                                                                                                                              // Shared session-ticket key rotation (s)
    serverCertificateRenewal: true,                                                                                                                                                                                                                                                                            // Renew the listener certificate without a restart
    serverCertificateRenewLeadDays: 0,                                                                                                                                                                                                                                                                         // Renew the listener certificate this long before it expires (days, 0 = at a third of its validity)
    ocspStapling: "auto",                                                                                                                                                                                                                                                                                      // Staple an OCSP response on every listener
    mainPortSharedTickets: true,                                                                                                                                                                                                                                                                               // Main port shares the cluster session-ticket key; restart to apply
    sessionTimeoutS: 300,                                                                                                                                                                                                                                                                                      // TLS session lifetime (s)
    sessionCacheSize: 2048,                                                                                                                                                                                                                                                                                    // TLS session cache size (sessions)
    resumedChainWaitMs: 2000,                                                                                                                                                                                                                                                                                  // Wait for a resumed session's certificate chain (ms)
    acceptSha224ClientCertificates: false,                                                                                                                                                                                                                                                                     // Accept client certificates signed over SHA-224
    trustAnchorsFile: "",                                                                                                                                                                                                                                                                                      // Client certificate trust anchors file; restart to apply
    selfSignedValidityYears: 2,                                                                                                                                                                                                                                                                                // Self-signed certificate validity (years); restart to apply
    selfSignedOrganization: "iya-sts"                                                                                                                                                                                                                                                                          // Self-signed certificate organization; restart to apply
  },

  // --- Certificate sign-in ---------------------------------------------
  certSignIn: {
    profiles: "",              // Certificate sign-in profiles (JSON)
    requireRevocation: "auto", // Require a verified revocation status at certificate sign-in
    handoff: false             // Offer a certificate sign-in on its own listener
  },

  // --- Listener: LDAPS -------------------------------------------------
  ldap: {
    ldapsDisableOptionalClientCertificate: true,                                                                                   // LDAPS: do not ask for a client certificate
    ldapsRequireClientCertificate: false,                                                                                          // LDAPS: require a client certificate
    port: 389,                                                                                                                     // LDAP port; restart to apply
    tlsPort: 636,                                                                                                                  // LDAPS port; restart to apply
    autocreateUsers: true,                                                                                                         // Auto-create users
    maxEntries: 2000,                                                                                                              // Maximum entries
    maxCertificatesPerEntry: 8,                                                                                                    // Certificates stored on one entry
    workerDirectory: "auto",                                                                                                       // Directory held in memory, or as a window; restart to apply
    workerCacheEntries: 10000,                                                                                                     // Directory window size (entries)
    workerDirectoryTimeoutMs: 2000,                                                                                                // Worker directory read timeout (ms)
    workerDirectoryBudgetMs: 5000,                                                                                                 // Worker directory budget per request (ms)
    sizeLimit: 500,                                                                                                                // Search size limit
    timeLimit: 30,                                                                                                                 // Search time limit (s)
    maxMessageBytes: 5242880,                                                                                                      // Largest message from a bound client (bytes)
    maxMessageBytesBeforeBind: 131072,                                                                                             // Largest message before a bind (bytes)
    selfWritableAttributes: "telephoneNumber,mobile,homePhone,displayName,preferredLanguage,postalAddress,street,l,st,postalCode", // Attributes a person may change on their own entry
    directoryReadableAttributes: "",                                                                                               // Attributes a person may read of other people
    groupMembersReadable: false                                                                                                    // Members may read their group's member list
  },

  // --- Outbound TLS ----------------------------------------------------
  outboundTls: {
    defaultProfile: "auto", // Default outbound TLS profile
    profiles: "",           // Outbound TLS profiles
    rules: ""               // Outbound TLS profile rules
  },

  // --- OID4VCI ---------------------------------------------------------
  oid4vci: {
    enabled: true,                                                     // Offer verifiable credential issuance
    walletUrl: "",                                                     // Web wallet URL
    walletInvocation: "openid-credential-offer",                       // How a wallet app is handed an offer
    authorizationServer: "",                                           // Authorization server
    batchSize: 4,                                                      // Batch size
    deferredReadyMs: 4000,                                             // Deferred: ready after (ms)
    deferredIntervalS: 2,                                              // Deferred: poll interval (s)
    offerUsername: "diploma.student",                                  // Offer username
    requestEncryptionRequired: false,                                  // Require encrypted credential requests
    txCodeLength: 5,                                                   // Transaction Code length (digits)
    txCodeMaxAttempts: 5,                                              // Wrong Transaction Codes before the code is spent (product)
    offerTtlS: 600,                                                    // Credential Offer lifetime (s)
    walletIssuancePath: "",                                            // Web wallet issuance page
    requestEncryptionEncValues: "A128GCM,A256GCM",                     // Request encryption: enc values
    responseEncryptionEncValues: "A128GCM,A256GCM",                    // Response encryption: enc values
    responseEncryptionRequired: false,                                 // Require encrypted credential responses
    credentialLifetimeS: 2592000,                                      // Issued credential lifetime (s)
    credentialSigningAlgorithm: "ES384",                               // Algorithm credentials are signed with
    mdocDoctype: "urn:iya:sts:mdoc:identity",                          // mdoc document type
    mdocNamespace: "urn:iya:sts:mdoc",                                 // mdoc data namespace
    mdocValidityDays: 365,                                             // mdoc validity (days)
    mdocAgeThresholds: "18,21",                                        // mdoc age-over thresholds
    mdocIssuingCountry: "US",                                          // mdoc issuing country
    mdocIssuingAuthority: "Iya STS",                                   // mdoc issuing authority
    mdocSigningAlgorithm: "ES256",                                     // mdoc signature algorithm
    credentialCertificateHeader: "x5c",                                // Credential certificate header
    trustedListCertificateHeader: "x5c",                               // Trusted list certificate header
    trustedListTerritory: "",                                          // Trusted list scheme territory
    trustedListLifetimeH: 24,                                          // Trusted list lifetime (hours)
    signedMetadataCertificateHeader: "x5u",                            // Issuer signed_metadata certificate header
    proofIatWindowS: 600,                                              // Proof of possession iat window (s)
    cNonceTtlS: 300,                                                   // c_nonce lifetime (s)
    cNonceCacheSize: 10000,                                            // c_nonce values held (per realm)
    issuerDisplayName: "Iya-STS Credential Issuer",                    // Issuer display name
    domainLinkageLifetimeS: 31536000,                                  // Domain Linkage Credential lifetime (s)
    sdJwtIssuerDid: false,                                             // Name the SD-JWT VC issuer by DID; restart to apply
    ldpVcIssuerDid: false,                                             // Name the ldp_vc issuer by DID; restart to apply
    ldpVcMandatoryPointers: "/issuer,/type,/validFrom,/validUntil",    // ldp_vc mandatory JSON pointers
    ldpVcDidMandatoryPointers: "/issuer,/type,/validFrom,/validUntil", // ldp_vc (did:web) mandatory JSON pointers
    statusListTtlS: 300,                                               // Status list time to live (s)
    statusListLifetimeS: 86400,                                        // Status list lifetime (s)
    keyAttestationRequired: false,                                     // Require a key attestation
    keyAttestationTrustedCertificates: "",                             // Trusted key attesters (PEM)
    didHolderBinding: "",                                              // Bind to the person's DID
    agentCredentials: false                                            // Agent credentials
  },

  // --- OID4VP ----------------------------------------------------------
  oid4vp: {
    clientId: "sts-verifier",                        // Verifier client ID
    walletInvocation: "openid4vp",                   // How a wallet app is handed a request
    requestObjectCertificateHeader: "x5u",           // Request Object certificate header
    kbMaxAgeS: 600,                                  // Key Binding max age (s)
    signInSelfIssued: false,                         // Sign in with a self-issued ID (SIOPv2)
    siopIdTokenMaxAgeS: 300,                         // Self-issued ID Token max age (s)
    clientIdPrefix: "pre-registered",                // Client Identifier prefix of a signed request
    x509DnsName: "",                                 // DNS name of the x509_san_dns Client Identifier
    x509SigningAlgorithm: "ES256",                   // Signing algorithm of an x509 Client Identifier request
    requestObjectSigningAlgorithm: "ES384",          // Signing algorithm of a signed request
    verifierAttestation: "",                         // Verifier Attestation JWT
    claims: "given_name,family_name",                // Requested claims
    presentationRequestTtlS: 600,                    // Presentation request lifetime (s)
    maxTransactions: 5000,                           // Presentation requests waiting (per realm)
    signInRegisterMaxEntries: 10000,                 // Wallet sign-in register size (per realm)
    walletPresentationPath: "",                      // Web wallet presentation page
    allowedWalletUrls: "",                           // Other wallet URLs a request link may name (product)
    trustedIssuerCertificates: "",                   // Other trusted credential issuers (PEM)
    expectedVct: "urn:iya:sts:sd-jwt-vc:identity",   // Expected SD-JWT VC type (vct)
    mdocTrustAnchors: "",                            // Trusted mdoc issuing authorities (IACA certificates, PEM)
    expectedDoctype: "urn:iya:sts:mdoc:identity",    // Expected mdoc document type (docType)
    mdocNamespace: "urn:iya:sts:mdoc",               // mdoc namespace the requested claims are read from
    maxRequestedClaims: 40,                          // Claims one request may ask for
    signIn: true,                                    // Sign in with a wallet
    signInClientIdPrefix: "x509_hash",               // Wallet sign-in: Client Identifier prefix
    signInResponseMode: "direct_post.jwt",           // Wallet sign-in: response mode
    signInTtlS: 300,                                 // Wallet sign-in lifetime (s)
    signInPollS: 3,                                  // Wallet sign-in page refresh (s)
    signInCrossDevice: false,                        // Wallet sign-in QR code (cross-device, relayable)
    signInFormats: "dc+sd-jwt,jwt_vc_json,mso_mdoc", // Wallet sign-in credential formats
    signInDcApiResponseMode: "dc_api.jwt",           // Digital Credentials API response mode
    responseEncryptionKeyAlgs: "HPKE-10-KE,ECDH-ES", // Encrypted response: key algorithms offered
    statusListMaxCacheS: 3600,                       // Longest a fetched status list is kept (s)
    requireStatusReference: "all",                   // Require a status reference on every presented credential
    statusOptionalIssuers: ""                        // Trusted issuers exempt from the status reference
  },

  // --- OID4VCI ---------------------------------------------------------
  oid4vc: {
    bbs2023LegacyFormat: false, // Use the pre-1.1 bbs-2023 format
    walletCompatibility: false  // Wallet compatibility mode
  },

  // --- OpenID Federation -----------------------------------------------
  oidfed: {
    signingAlg: "ES384",                           // Federation Entity Key algorithm
    keyRotationDays: 180,                          // Federation Entity Key lifetime (days)
    keyOverlapDays: 14,                            // Federation Entity Key overlap (days)
    statementLifetimeS: 86400,                     // Entity Statement lifetime (s)
    realmsAreSubordinates: true,                   // Every realm is a subordinate of the default realm
    authorityHints: "",                            // Authority hints
    organizationName: "",                          // Organization name
    contacts: "",                                  // Contacts
    logoUri: "",                                   // Logo URI
    policyUri: "",                                 // Policy URI
    organizationUri: "",                           // Organization URI
    trustMarkLifetimeS: 31536000,                  // Trust Mark lifetime (s)
    clientRegistrationTypes: "automatic,explicit", // Client registration through the federation
    registrationLifetimeS: 86400,                  // Federated registration lifetime (s)
    maxAuthorityHints: 5,                          // Authority hints followed per entity
    maxChainDepth: 6,                              // Longest Trust Chain
    maxFetchesPerResolution: 24,                   // Fetches per resolution
    fetchTimeoutMs: 5000,                          // Fetch timeout (ms)
    fetchMaxBytes: 262144,                         // Largest fetched statement (bytes)
    resolveCacheS: 3600,                           // Resolution cache lifetime (s)
    resolveCacheMax: 1000,                         // Resolutions kept
    clockSkewS: 60,                                // Clock skew allowed (s)
    listPageMax: 50,                               // Longest listing page
    collectionCrawlS: 3600,                        // Entity Collection crawl (s)
    collectionMaxEntities: 500,                    // Entities collected
    collectionMaxFetches: 100,                     // Lists fetched per crawl
    collectionMaxAgeS: 86400,                      // Crawl kept for (s)
    collectionCacheS: 300                          // In-process collection kept for (s)
  },

  // --- Person DIDs -----------------------------------------------------
  did: {
    personPublishing: false,     // Publish a did:web for a person
    personCustody: "wallet",     // Who holds the private key of a person's DID
    personMaxPerPerson: 3,       // Published DIDs one person may hold
    personKeyAlgorithm: "ES384"  // Key algorithm of a realm-generated DID key
  },

  // --- W3C VC API ------------------------------------------------------
  vcApi: {
    enabled: false,    // Serve the W3C VC API
    maxPerWindow: 600  // VC API calls one client may make per rate-limit window
  },

  // --- Kerberos --------------------------------------------------------
  krb5: {
    enabled: true,                                         // Enable Kerberos
    realm: "EXAMPLE.COM",                                  // Realm; restart to apply
    kdcPort: 88,                                           // KDC port; restart to apply
    servicePrincipal: "HTTP/web.example.com",              // Service principal; restart to apply
    servicePassword: "service-account-password",           // Service principal password; restart to apply
    serviceSalt: "",                                       // Service principal salt; restart to apply
    allowSha1Enctypes: false,                              // Offer AES with SHA-1 in product; restart to apply
    enctypes: "18,17,20,19,23",                            // Encryption types; restart to apply
    kvno: 3,                                               // Key version number; restart to apply
    ticketLifetimeSeconds: 36000,                          // Ticket lifetime (s)
    renewLifetimeSeconds: 604800,                          // Renewable lifetime (s)
    logonServer: "DC01",                                   // PAC logon server
    pacClaims: false,                                      // PAC client claims (PAC_CLIENT_CLAIMS_INFO)
    maxRequestBytes: 131072,                               // Largest KDC request over TCP (bytes)
    udpMaxReplyBytes: 1465,                                // Largest KDC reply over UDP (bytes)
    serviceMaxTokenBytes: 65536,                           // Largest AP-REQ the acceptor reads (bytes)
    replayCacheMaxEntries: 10000,                          // Replay cache size
    spnegoPendingTtlSeconds: 120,                          // Unfinished SPNEGO negotiation lifetime (s)
    spnegoMaxPending: 64,                                  // Unfinished SPNEGO negotiations held
    clockSkew: 300,                                        // Clock skew (s)
    clockOffset: 0,                                        // Clock offset (s)
    userPassword: "password!",                             // User password; restart to apply
    unknownUsers: "nosuchuser,nobody",                     // Names that stay unknown
    autoServicePassword: "auto-service-password",          // Auto-created service password; restart to apply
    krbtgtPassword: "krbtgt-mock-password",                // krbtgt password; restart to apply
    domainSid: "S-1-5-21-1004336348-1177238915-682003330", // Domain SID; restart to apply
    crossRealmClassicDelegation: false,                    // Classic delegation across trusts
    s4uRoleSubject: "user",                                // Whose role a service requires under S4U
    requireSidFilteringInProduct: true,                    // Require SID filtering on trusts
    maxReferralHops: 5,                                    // Most trusts a referral path crosses
    trustKeyGraceSeconds: 0,                               // Grace for a rotated trust key (s)
    spnegoAuthentication: true,                            // Sign in with a Kerberos ticket
    personKeys: true,                                      // Kerberos keys for directory people
    retainedKeyVersions: 1,                                // Previous key versions kept
    retainedKeyTtlS: 0,                                    // Previous key version lifetime (s)
    krbtgtRotationIntervalDays: 180,                       // Rotate the krbtgt key every (days)
    serviceKeyRotationIntervalDays: 180,                   // Rotate this service's own acceptor key every (days)
    pkinit: true,                                          // PKINIT (certificate pre-authentication)
    pkinitRequireFreshness: true,                          // PKINIT requires a freshness token
    pkinitRequirePaChecksum2: false,                       // PKINIT requires paChecksum2
    pkinitLegacyKdf: false,                                // PKINIT accepts RFC 4556's own key derivation
    pkinitKdcKeyAlgorithm: "ec-p384",                      // PKINIT KDC key algorithm
    anonymousPkinit: true,                                 // Anonymous PKINIT (FAST armor)
    spnegoLoginButton: true,                               // Offer Kerberos at the sign-in screen
    s2kparams: "omit",                                     // Send s2kparams
    s2kIterationsGraceDays: 90                             // Days before an old-count Kerberos key is refused
  },

  // --- SCIM ------------------------------------------------------------
  scim: {
    enabled: true,               // SCIM enabled
    maxResults: 200,             // Maximum results per page
    bulkMaxOperations: 100,      // Bulk operation limit
    bulkMaxPayloadSize: 1048576, // Bulk payload limit
    authDiscovery: false,        // Authenticate discovery too
    inventOnCreate: true,        // Fill a provisioned person in (development mode)
    protectAdministrators: true, // Refuse SCIM writes of administrators
    agents: false,               // Agent resource
    agentGovernance: false,      // Governance extension of the Agent resource
    authRealm: "SCIM",           // Authentication realm
    scopeRead: "scim:read",      // OAuth scope to read
    scopeWrite: "scim:write",    // OAuth scope to write
    authBearer: true,            // Offer OAuth 2.0 tokens
    authBasic: true,             // Offer HTTP Basic
    authDigest: true,            // Offer HTTP Digest
    digestPassword: "password!", // The shared Digest password
    digestNonceSeconds: 300,     // Digest nonce lifetime
    digestMd5: false,            // Offer MD5 for Digest
    maxDigestNonces: 2000,       // Digest nonces held
    authHoba: true,              // Offer HOBA
    hobaMaxAgeSeconds: 600,      // HOBA challenge lifetime
    maxHobaChallenges: 2000,     // HOBA challenges held
    maxHobaSeen: 5000,           // HOBA signatures remembered
    authCookie: true,            // Offer the session cookie
    authClientCert: true         // Offer TLS client certificates
  },

  // --- SCIM client -----------------------------------------------------
  scimClient: {
    attempts: 8,                // Delivery attempts
    timeoutMs: 15000,           // Request timeout (ms)
    backoffMs: 10000,           // Retry backoff (ms)
    maxBackoffMs: 3600000,      // Longest backoff (ms)
    leaseMs: 300000,            // Delivery lease (ms)
    sweepS: 15,                 // Delivery sweep (seconds)
    retentionS: 604800,         // Retention (seconds)
    maxRows: 200000,            // Deliveries kept per realm
    concurrency: 4,             // Concurrent deliveries
    summaryS: 300,              // Summary interval (seconds)
    reconcileCheckS: 60,        // Reconciliation check (seconds)
    pageSize: 100,              // Reconciliation page size
    etagRetries: 3,             // ETag re-reads
    allowHttp: false,           // Allow http:// to a service provider (development only)
    skipTlsVerification: false, // Skip TLS verification to a service provider (development only)
    caFile: ""                  // CA certificates file
  },

  // --- XACML -----------------------------------------------------------
  conditionalAccess: {
    enabled: false,         // Conditional access
    maxPolicies: 200,       // Conditional access policies a realm may hold
    signalTtlMinutes: 1440  // How long a shared signal counts
  },

  // --- AuthZEN ---------------------------------------------------------
  authzen: {
    enabled: true,                         // AuthZEN enabled
    callerAuthentication: "mtls",          // How an AuthZEN caller authenticates
    resolveSubjectTypes: "user",           // Subject types that name a directory person
    batchEnabled: true,                    // Batch evaluations enabled
    maxEvaluations: 64,                    // Evaluations one batch may carry
    maxBodyBytes: 262144,                  // Largest batch request (bytes)
    extAuthz: false,                       // Answer a gateway's external authorization checks
    extAuthzHoldCalls: false,              // Let a call that needs an approval wait
    extAuthzMaxMessageBytes: 1048576,      // Largest external authorization check (bytes)
    signedMetadata: true,                  // Sign the AuthZEN metadata
    obligationsProfile: true,              // Hand obligations to a PEP that declares them
    tokenExchange: false,                  // Decide OAuth token exchanges for other servers
    searchEnabled: true,                   // Search APIs enabled
    searchMaxCandidates: 1000,             // Candidates one search decides
    searchPageSize: 50,                    // Results per search page
    returnReasons: false,                  // Return the reasons for a decision
    accessRequests: true,                  // Access requests and approvals
    accessRequestDenialLifetimeS: 600,     // How long a requestable denial may be submitted (seconds)
    accessRequestLifetimeS: 604800,        // How long an access request waits for an approver (seconds)
    accessRequestMaxApprovalS: 86400,      // The longest an approval holds (seconds)
    accessRequestEmergencyS: 3600,         // How long emergency access holds (seconds)
    accessRequestRetryAfterS: 30,          // Retry-After on a pending access request (seconds)
    accessRequestMaxPending: 10000,        // Pending access requests a realm holds
    accessRequestMaxDenials: 100000,       // Requestable denials a realm records
    accessRequestDisplay: false,           // Display hints on access requests
    accessRequestForm: false,              // Hosted form for access requests
    accessRequestCatalogs: false,          // Catalogs for access requests
    accessRequestCatalogItemFields: false, // Catalog item details on access requests
    accessRequestCatalogScopes: false,     // Dependent catalog on access requests
    accessRequestActor: false,             // Acting parties on access requests
    accessRequestActorRouting: false,      // Route access requests by actor
    accessRequestActorAssertions: false,   // Actor assertions on access requests
    accessRequestBulk: false,              // Bulk access requests
    accessRequestBulkCallbacks: false,     // Callbacks on bulk access requests
    accessRequestMaxBulkItems: 16,         // Items in one bulk access request
    accessRequestStandingCallbacks: false, // Standing access request subscriptions
    accessRequestSignals: false,           // Access request events over Shared Signals
    callbackAttempts: 5,                   // Access request callback attempts
    callbackBackoffS: 60,                  // Access request callback backoff (seconds)
    externalPdp: false,                    // Ask an external PDP before a token exchange.
    externalPdpUrl: "",                    // External AuthZEN PDP address.
    externalPdpTimeoutMs: 5000,            // External PDP timeout (milliseconds).
    externalPdpClientCertFile: "",         // Client certificate for the external PDP.
    externalPdpClientKeyFile: "",          // Client key for the external PDP.
    externalPdpCaFile: ""                  // CA file for the external PDP.
  },

  // --- UMA -------------------------------------------------------------
  uma: {
    enabled: false,                                 // User-Managed Access enabled
    authorizationPolicy: "uma-authorization",       // The realm's UMA authorization policy
    ticketLifetimeS: 300,                           // Permission ticket lifetime (seconds)
    rptLifetimeS: 600,                              // RPT lifetime (seconds)
    rptRefreshToken: false,                         // Issue a refresh token with an RPT
    pctLifetimeS: 2592000,                          // Persisted claims token lifetime (seconds)
    partialRpt: true,                               // Issue an RPT for the permissions granted when some are refused
    ownerAlfaEditing: false,                        // Let a resource owner edit their document as ALFA
    requestingPartyAttributes: "uid,mail,memberOf", // Directory attributes the owner's layer may read
    pendingLifetimeS: 86400,                        // How long an owner's approval is waited for (seconds)
    maxPendingPerOwner: 50,                         // Pending approvals one owner may hold
    maxOwnerPolicyBytes: 262144,                    // Largest owner document (bytes)
    maxOwnerRules: 500,                             // Most rules in an owner document
    maxResourcesPerOwner: 1000,                     // Resources one owner may have registered
    maxResourceScopes: 64                           // Most scopes on one resource
  },

  // --- SSF -------------------------------------------------------------
  ssf: {
    enabled: true,                                                                                                                                        // SSF enabled
    issuer: "",                                                                                                                                           // Transmitter issuer identifier
    signingAlgorithm: "RS256",                                                                                                                            // Algorithm SETs are signed with
    setCertificateHeader: "x5u",                                                                                                                          // SET certificate header
    deliveryMethods: "urn:ietf:rfc:8935,urn:ietf:rfc:8936",                                                                                               // Delivery methods offered
    defaultSubjects: "ALL",                                                                                                                               // What an empty subject list means
    personStreamsSelfOnly: true,                                                                                                                          // A person's own stream carries only their events
    applicationStreamScope: "active-sessions",                                                                                                            // Which people an application's stream hears about
    streamStatusOnCreate: "enabled",                                                                                                                      // Status a new stream is created in
    minVerificationInterval: 60,                                                                                                                          // Minimum verification interval (s)
    verificationRateLimit: false,                                                                                                                         // Enforce the verification interval
    criticalSubjectMembers: "",                                                                                                                           // Critical complex-subject members
    eventsSupported: "https://schemas.openid.net/secevent/ssf/event-type/verification,https://schemas.openid.net/secevent/ssf/event-type/stream-updated", // Event types offered
    pushDelivery: true,                                                                                                                                   // Make outbound push requests
    pushAllowedHosts: "",                                                                                                                                 // Push endpoint allowlist
    pushAllowHttp: false,                                                                                                                                 // Allow http:// to a receiver (development only)
    pushSkipTlsVerification: false,                                                                                                                       // Skip TLS verification to a receiver (development only)
    pushCaFile: "",                                                                                                                                       // CA certificates for push delivery
    pushTimeoutMs: 10000,                                                                                                                                 // Push timeout (ms)
    pushMaxResponseBytes: 65536,                                                                                                                          // Largest push response read (bytes)
    pushRetries: 0,                                                                                                                                       // Push retries
    pushRetryDelayMs: 1000,                                                                                                                               // Push retry delay (ms)
    pushConcurrency: 8,                                                                                                                                   // Concurrent pushes
    pushBacklog: 2000,                                                                                                                                    // Pushes waiting for a slot
    deadStreamTimeoutS: 300,                                                                                                                              // Dead stream timeout (seconds)
    deadLetterRetentionS: 3600,                                                                                                                           // Dead letters kept (seconds)
    deadLetterMaxPerStream: 1000,                                                                                                                         // Dead letters per stream
    deadLetterSweepS: 60,                                                                                                                                 // Dead-letter sweep interval (seconds)
    authBasic: true,                                                                                                                                      // Offer HTTP Basic
    authClientCert: true,                                                                                                                                 // Offer TLS client certificates
    internalReceivers: true,                                                                                                                              // Register the console, the portal and reports as receivers; restart to apply
    internalPollMs: 1000,                                                                                                                                 // Console and portal poll interval (milliseconds)
    announcementPollMs: 5000,                                                                                                                             // Announcement check interval in each open tab (milliseconds)
    announcementKeepS: 60,                                                                                                                                // How long a receiver keeps an announcement (seconds)
    announcementMaxChars: 500,                                                                                                                            // Longest announcement (characters)
    maxStreams: 25,                                                                                                                                       // Streams per receiver
    inactivityTimeoutS: 0,                                                                                                                                // Stream inactivity timeout (s)
    inactivityAction: "pause",                                                                                                                            // What an inactive stream becomes
    personStreamInactivityTimeoutS: 86400,                                                                                                                // Inactivity timeout for a person's poll stream (s)
    personStreamInactivityAction: "delete",                                                                                                               // What an inactive person's poll stream becomes
    verificationEveryS: 0,                                                                                                                                // Transmitter-initiated verification (s)
    streamMaintenanceSweepS: 60,                                                                                                                          // Stream maintenance sweep interval (s)
    maxSubjectsPerStream: 100,                                                                                                                            // Subjects per stream
    maxQueuedEvents: 200,                                                                                                                                 // Queued events per stream
    pollMaxEvents: 20,                                                                                                                                    // Events per poll
    maxReceivedEvents: 200,                                                                                                                               // Received events kept
    maxStreamLogEntries: 200,                                                                                                                             // Log lines per stream
    authScopeRead: "ssf.read",                                                                                                                            // Scope to read a stream
    authScopeWrite: "ssf.manage",                                                                                                                         // Scope to change a stream
    receiveRequireSignature: false,                                                                                                                       // Refuse a SET whose signature does not verify
    foreignPollS: 30,                                                                                                                                     // Partner signals poll interval (s)
    foreignPollMaxEvents: 50,                                                                                                                             // Events asked per partner poll
    foreignPollMaxRounds: 5,                                                                                                                              // Partner poll rounds
    foreignInboxMax: 500,                                                                                                                                 // Partner SETs kept
    foreignTimeoutMs: 10000,                                                                                                                              // Partner signals timeout (ms)
    actOnSignalsInDevelopment: false,                                                                                                                     // This service's own applications act on received signals in development
    signalsRevokeGrants: true,                                                                                                                            // A federation partner's signals revoke the person's grants and tokens
    legacySubClaim: false,                                                                                                                                // Also emit the deprecated `sub` claim (development only)
    breakSetSignature: false                                                                                                                              // Sign every SET badly (development only)
  },

  // --- CAEP ------------------------------------------------------------
  caep: {
    enabled: true,                                                                                                                                                                    // CAEP enabled
    autoEmit: true,                                                                                                                                                                   // Emit events when something really happens
    autoEmitTypes: "session-established,session-presented,session-revoked,credential-change,assurance-level-change,token-claims-change,risk-level-change,device-compliance-change",   // Which acts emit automatically
    eventsSupported: "session-revoked,session-established,session-presented,token-claims-change,credential-change,assurance-level-change,device-compliance-change,risk-level-change", // CAEP event types offered
    assuranceNamespace: "NIST-AAL",                                                                                                                                                   // Assurance namespace
    defaultRiskLevel: "MEDIUM",                                                                                                                                                       // Default risk level
    reasonLanguage: "en",                                                                                                                                                             // Language tag on reason_admin / reason_user
    includeReasons: true,                                                                                                                                                             // Send reason_admin and reason_user
    maxSessionsTracked: 200,                                                                                                                                                          // Sessions tracked
    eventsPerSession: 25,                                                                                                                                                             // Events remembered per session
    historyPerSession: 10,                                                                                                                                                            // Credential changes remembered per session
    omitEventTimestamp: false                                                                                                                                                         // Leave event_timestamp out
  },

  // --- Risk ------------------------------------------------------------
  risk: {
    datasetsDirectory: "",                                 // Dataset directory
    datasetsDirectoryScanS: 300,                           // Dataset directory scan interval (seconds)
    uploadDirectory: "./data/risk-uploads",                // Dataset upload directory
    uploadMaxBytes: 2147483648,                            // Largest dataset upload (bytes)
    maxSkippedLinesPercent: 10,                            // Largest share of a dataset's lines that may fail to parse (percent)
    expandedMaxBytes: 8589934592,                          // Largest expanded dataset (bytes)
    expansionMaxRatio: 100,                                // Largest expansion ratio
    importStallMinutes: 15,                                // An import with no progress is abandoned after (minutes)
    uploadSweepS: 60,                                      // Upload clean-up interval (seconds)
    uploadsInProgressPerPerson: 2,                         // Dataset uploads in progress per person
    uploadBytesInProgressPerPerson: 4294967296,            // Dataset upload bytes in progress per person
    uploadsInProgressPerRealm: 4,                          // Dataset uploads in progress per realm
    uploadBytesInProgressPerRealm: 8589934592,             // Dataset upload bytes in progress per realm
    datasetShrinkLimitPercent: 50,                         // Largest shrink accepted (percent)
    supersededRetentionDays: 30,                           // Keep a superseded version (days)
    maxVersionsKept: 8,                                    // Dataset versions kept
    geoStaleAfterDays: 45,                                 // Geolocation and ASN data is stale after (days)
    ipListStaleAfterHours: 24,                             // Tor and reputation lists are stale after (hours)
    recordFailures: true,                                  // Record attributable failures
    failureRetentionDays: 30,                              // Keep failures (days)
    assessSignIns: true,                                   // Assess every sign-in
    enforceInDevelopment: false,                           // Enforce risk decisions in development mode
    refuseProtectedHighWithoutStepUp: false,               // Refuse a HIGH-risk administrator who holds no second factor
    standingValidMinutes: 720,                             // A person's standing answers for (minutes)
    fingerprinting: false,                                 // Fingerprint the browser at sign-in
    breachCheck: "on",                                     // Refuse passwords known from data breaches
    breachCheckFailClosed: false,                          // Refuse a password the breach service could not check
    breachCheckAtSignIn: true,                             // Ask a breached password to be changed at sign-in
    breachApiUrl: "https://api.pwnedpasswords.com/range/", // Pwned Passwords range API
    breachCacheMinutes: 60,                                // Keep a range answer (minutes)
    breachCacheSize: 5000,                                 // Range answers each process keeps
    breachTimeoutMs: 3000,                                 // Wait for the range API (milliseconds)
    mdsTrustAnchors: "",                                   // FIDO metadata trust anchors (PEM)
    mdsUrl: "",                                            // FIDO metadata BLOB address
    mdsRefreshS: 86400,                                    // Download the FIDO metadata every (seconds)
    mdsMaxBytes: 33554432,                                 // Largest FIDO metadata BLOB (bytes)
    mdsStaleGraceDays: 7,                                  // FIDO metadata grace after its nextUpdate (days)
    rescoreEveryS: 300,                                    // Re-check live sessions every (seconds)
    standingCacheSize: 20000,                              // People whose standing each process holds
    mediumScorePercent: 300,                               // MEDIUM from (percent of a score of 1)
    highScorePercent: 1000,                                // HIGH from (percent of a score of 1)
    minimumHistory: 5,                                     // Earlier sign-ins before a person is scored
    populationUsersCacheS: 60,                             // Seconds the realm's user count is kept
    geoMinimumCount: 3,                                    // Fewest people a place is numbered with on the map
    listsMatchSpecialPurpose: true,                        // Lists match private and reserved addresses
    accountFailureThreshold: 5,                            // Refused passwords for one person that are a signal
    networkFailureThreshold: 20,                           // Refused passwords from one network that are a signal
    networkSignupThreshold: 10,                            // Accounts one network may create in an hour before a signal
    signalFactors: "",                                     // Signal factors
    calibrationMediumPercent: 5,                           // Calibration: MEDIUM or worse (percent of sign-ins)
    calibrationHighPercent: 1,                             // Calibration: HIGH (percent of sign-ins)
    assessmentRetentionDays: 90,                           // Keep assessments (days)
    historyRetentionDays: 180                              // Keep the model's history (days)
  },

  // --- RISC ------------------------------------------------------------
  risc: {
    enabled: true,                                                                                                                                                                                                                                                                                    // RISC enabled
    autoEmit: true,                                                                                                                                                                                                                                                                                   // Emit events when the directory really changes
    autoEmitTypes: "account-purged,account-disabled,account-enabled,identifier-changed,identifier-recycled,account-credential-change-required,recovery-information-changed,recovery-activated,credential-compromise,opt-out-initiated,opt-out-cancelled,opt-out-effective,opt-in",                    // Which acts emit automatically
    recycleWindowDays: 365,                                                                                                                                                                                                                                                                           // Recycled identifier window (days)
    optOutDelayHours: 24,                                                                                                                                                                                                                                                                             // Opt-out takes effect after (hours)
    eventsSupported: "account-credential-change-required,account-purged,account-disabled,account-enabled,identifier-changed,identifier-recycled,credential-compromise,opt-in,opt-out-initiated,opt-out-cancelled,opt-out-effective,recovery-activated,recovery-information-changed,sessions-revoked", // RISC event types offered
    subjectFormat: "iss_sub",                                                                                                                                                                                                                                                                         // How an account subject is named
    honourOptOut: true,                                                                                                                                                                                                                                                                               // Stop sending about an account that opted out
    googleSubjectType: false,                                                                                                                                                                                                                                                                         // Write subject_type instead of format
    reasonLanguage: "en",                                                                                                                                                                                                                                                                             // Language tag on reason_admin / reason_user
    includeReasons: true,                                                                                                                                                                                                                                                                             // Send reason_admin and reason_user
    omitEventTimestamp: false,                                                                                                                                                                                                                                                                        // Leave event_timestamp out
    maxAccountsTracked: 200,                                                                                                                                                                                                                                                                          // Accounts tracked
    eventsPerAccount: 25,                                                                                                                                                                                                                                                                             // Events remembered per account
    historyPerAccount: 10                                                                                                                                                                                                                                                                             // Credential and identifier changes remembered per account
  },

  // --- Group claim -----------------------------------------------------
  groups: {
    claim: true,              // Carry a groups claim
    claimName: "groups",      // Claim name
    claimValue: "cn",         // What names a group
    claimFromMemberOf: false, // Believe an entry's own memberOf (retired, ignored)
    claimMaxBytes: 4096       // Largest groups claim in a token (bytes)
  },

  // --- Roles -----------------------------------------------------------
  roles: {
    claim: true,                             // Carry a roles claim
    dynamicSelection: true,                  // Offer dynamic roles at sign-in
    claimName: "roles",                      // Role claim name
    enforceIssuance: true,                   // Decide issuance on roles
    maxRoles: 200,                           // Maximum roles
    remotePepGroup: "remote-peps",           // Group granting the REMOTE_PEPS role
    xacmlUserGroup: "xacml-users",           // Group granting the XACML_USER role
    pivKeyRecoveryGroup: "piv-key-recovery", // Group granting the PIV_KEY_RECOVERY role
    agentSupervisorGroup: "",                // Group of Agent Supervisors
    authzenPepGroup: "authzen-peps"          // Group granting the AUTHZEN_PEPS role
  },

  // --- Audit export ----------------------------------------------------
  auditExport: {
    enabled: true,                                                                                                 // Audit export
    localDatabase: true,                                                                                           // Count the local database as an audit export target; restart to apply
    allowNone: false,                                                                                              // Allow no audit export destination; restart to apply
    intervalS: 5,                                                                                                  // Delivery interval (seconds)
    batch: 50,                                                                                                     // Events per destination per run
    timeoutMs: 5000,                                                                                               // Delivery timeout (milliseconds)
    budgetMs: 2000,                                                                                                // Time budget per destination (milliseconds)
    retryInitialMs: 1000,                                                                                          // First retry delay (milliseconds)
    retryMaxMs: 300000,                                                                                            // Maximum retry delay (milliseconds)
    retryMaxPeriodMs: 86400000,                                                                                    // Give up after (milliseconds)
    allowHttp: false,                                                                                              // Allow plain http
    skipTlsVerification: false,                                                                                    // Skip TLS verification (development only)
    caFile: "",                                                                                                    // CA certificates file
    allowPrivateDestinations: false,                                                                               // Allow private addresses
    redactKeys: "password,secret,token,authorization,client_secret,assertion,access_token,refresh_token,id_token"  // Attributes never exported
  },

  // --- Delegation ------------------------------------------------------
  delegation: {
    enabled: true,                  // Let a person name who may act for them
    maxRecords: 2000,               // Maximum delegation acts held
    defaultSemantics: "delegation", // Default semantics of an act
    protectedGroups: "",            // Groups never acted for
    actorRole: "DELEGATION_ACTOR"   // Role a person needs to act for somebody
  },

  // --- Logout ----------------------------------------------------------
  logout: {
    anyUser: true,         // Allow /logout to name somebody else
    kerberosSignOut: true, // A logout stops older Kerberos tickets at the KDC
    ldapDisconnect: true,  // A logout drops LDAP connections bound as that person
    maxRows: 500           // Maximum rows in one logout inventory
  },

  // --- SPIFFE ----------------------------------------------------------
  spiffe: {
    enabled: true,                                                            // Enable SPIFFE
    trustDomain: "example.org",                                               // Trust domain; restart to apply
    x509KeyType: "ec-p256",                                                   // X.509 authority key; restart to apply
    jwtKeyType: "ec-p256",                                                    // JWT authority key; restart to apply
    caTtl: 86400,                                                             // Authority lifetime (seconds); restart to apply
    svidTtl: 3600,                                                            // X509-SVID lifetime (seconds)
    jwtSvidTtl: 300,                                                          // JWT-SVID lifetime (seconds)
    refreshHint: 300,                                                         // Bundle refresh hint (seconds)
    svidSubject: "C=US,O=SPIRE",                                              // SVID subject DN
    caSubject: "CN=iya-sts SPIFFE {kind} ({trustDomain}),O=iya-sts",          // CA subject DN template
    retainedAuthorities: 4,                                                   // Authorities kept published after a rotation
    agentSvidTtl: 0,                                                          // Agent SVID lifetime (seconds)
    joinTokenTtl: 600,                                                        // Join token lifetime (seconds)
    nodeAttestors: "join_token",                                              // Node attestors accepted
    attestationChallengeTimeout: 30,                                          // Attestation challenge timeout (s)
    x509popMode: "external_pki",                                              // x509pop mode
    x509popCaBundle: "",                                                      // x509pop trust anchors (PEM)
    x509popSpiffePrefix: "/spire-exchange/",                                  // x509pop SVID path prefix
    x509popAgentPathTemplate: "",                                             // x509pop agent path template
    x509popMaxIntermediates: 4,                                               // x509pop intermediates allowed
    x509popMaxRsaKeySize: 8192,                                               // x509pop largest RSA key (bits)
    x509popVerifyClientIp: false,                                             // x509pop verifies the client address
    x509popGroupTemplate: "",                                                 // x509pop group template
    x509popAllowedGroups: "",                                                 // x509pop allowed groups
    sshpopCertAuthorities: "",                                                // sshpop host certificate authorities
    sshpopCanonicalDomain: "",                                                // sshpop canonical domain
    sshpopAgentPathTemplate: "",                                              // sshpop agent path template
    sshpopVerifyClientIp: false,                                              // sshpop verifies the client address
    tpmDevidCaBundle: "",                                                     // tpm_devid DevID trust anchors (PEM)
    tpmEndorsementCaBundle: "",                                               // tpm_devid endorsement trust anchors (PEM)
    k8sPsatClusters: "",                                                      // k8s_psat clusters (JSON)
    httpChallengeAllowedDnsPatterns: "",                                      // http_challenge allowed host names (regular expressions)
    httpChallengeRequiredPort: 0,                                             // http_challenge required port
    httpChallengeAllowNonRootPorts: true,                                     // http_challenge allows ports above 1023
    httpChallengeTofu: true,                                                  // http_challenge trusts on first use
    httpChallengeVerifyClientIp: false,                                       // http_challenge verifies the client address
    awsIidPartition: "aws",                                                   // aws_iid partition
    awsIidAssumeRole: "",                                                     // aws_iid role to assume in the node's account
    awsIidSkipBlockDevice: false,                                             // aws_iid skips the block device check
    awsIidDisableInstanceProfileSelectors: false,                             // aws_iid skips the IAM role selectors
    awsIidLocalValidAccountIds: "",                                           // aws_iid accounts trusted without the block device check
    awsIidAgentPathTemplate: "",                                              // aws_iid agent path template
    awsIidVerifyOrganization: "",                                             // aws_iid organization check (JSON)
    awsIidEksClusterNames: "",                                                // aws_iid EKS clusters a node must belong to
    awsIidEndpoint: "",                                                       // aws_iid API endpoint override
    gcpIitProjectIdAllowList: "",                                             // gcp_iit projects allowed
    gcpIitAgentPathTemplate: "",                                              // gcp_iit agent path template
    gcpIitUseInstanceMetadata: false,                                         // gcp_iit reads the instance from Compute Engine
    gcpIitAllowedLabelKeys: "",                                               // gcp_iit instance labels made selectors
    gcpIitAllowedMetadataKeys: "",                                            // gcp_iit instance metadata made selectors
    gcpIitMaxMetadataValueSize: 128,                                          // gcp_iit largest metadata value
    gcpIitServiceAccountFile: "",                                             // gcp_iit service account key file
    gcpIitCertsUrl: "https://www.googleapis.com/oauth2/v1/certs",             // gcp_iit Google certificate URL
    azureImdsTenants: "",                                                     // azure_imds tenants (JSON)
    azureImdsAgentPathTemplate: "",                                           // azure_imds agent path template
    azureImdsAllowedMetadataDomains: "metadata.azure.com",                    // azure_imds signing certificate domains
    azureImdsTrustBundle: "",                                                 // azure_imds extra roots (PEM)
    azureImdsIntermediateHost: "www.microsoft.com",                           // azure_imds intermediate certificate host
    azureImdsDiscoveryUrl: "https://login.microsoftonline.com",               // azure_imds tenant discovery base URL
    workloadAttestors: "unix",                                                // Workload attestors
    workloadProcRoot: "/proc",                                                // Workload attestation /proc root
    unixDiscoverWorkloadPath: false,                                          // unix: attest the executable's path and digest
    unixWorkloadSizeLimit: 0,                                                 // unix: largest executable hashed (bytes)
    dockerSocketPath: "unix:///var/run/docker.sock",                          // docker: Engine API socket
    dockerApiVersion: "",                                                     // docker: Engine API version
    dockerPodmanSocketPath: "unix:///run/podman/podman.sock",                 // docker: rootful Podman API socket
    dockerPodmanSocketPathTemplate: "unix:///run/user/%d/podman/podman.sock", // docker: rootless Podman API socket template
    dockerUseRootlessPodman: false,                                           // docker: attest rootless Podman containers
    dockerSigstoreEnabled: false,                                             // docker: require a verified sigstore image signature
    dockerSigstorePublicKeyFiles: "",                                         // docker sigstore: cosign public key files
    dockerSigstoreTrustedRootFile: "",                                        // docker sigstore: pinned trusted_root.json file
    dockerSigstoreAllowedIdentities: "",                                      // docker sigstore: allowed signer identities
    dockerSigstoreSkippedImages: "",                                          // docker sigstore: images not verified
    dockerSigstoreAllowedRegistries: "",                                      // docker sigstore: registries signatures are fetched from
    dockerSigstoreRegistryAuthFile: "",                                       // docker sigstore: registry credentials file
    dockerSigstoreSkipTlog: false,                                            // docker sigstore: skip the Rekor transparency log (WARNING)
    dockerSigstoreIgnoreSct: false,                                           // docker sigstore: skip the certificate transparency SCT (WARNING)
    dockerSigstoreIgnoreAttestations: false,                                  // docker sigstore: do not require image attestations
    dockerSigstoreTufUrl: "https://tuf-repo-cdn.sigstore.dev",                // docker sigstore: TUF repository
    dockerSigstoreTufRootFile: "",                                            // docker sigstore: TUF trusted root.json file
    dockerSigstoreTufRefreshS: 86400,                                         // docker sigstore: TUF refresh interval (s)
    k8sKubeletReadOnlyPort: 0,                                                // k8s: kubelet read-only port
    k8sKubeletSecurePort: 0,                                                  // k8s: kubelet secure port
    k8sNodeName: "",                                                          // k8s: node name
    k8sNodeNameEnv: "MY_NODE_NAME",                                           // k8s: node name environment variable
    k8sCertificateFile: "",                                                   // k8s: kubelet client certificate file
    k8sPrivateKeyFile: "",                                                    // k8s: kubelet client key file
    k8sUseAnonymousAuthentication: false,                                     // k8s: anonymous to the kubelet
    k8sTokenFile: "",                                                         // k8s: kubelet bearer token file
    k8sSkipKubeletVerification: false,                                        // k8s: skip kubelet certificate verification (development only)
    k8sKubeletCaFile: "",                                                     // k8s: kubelet CA file
    k8sMaxPollAttempts: 60,                                                   // k8s: pod list attempts
    k8sPollRetryIntervalMs: 500,                                              // k8s: pod list retry interval (ms)
    k8sDisableContainerSelectors: false,                                      // k8s: pod selectors only
    k8sEnableNamespaceLabels: false,                                          // k8s: namespace label selectors
    maxJoinTokens: 256,                                                       // Unspent join tokens held
    maxPageSize: 1000,                                                        // Largest page a List* returns
    maxRecordedConnections: 512,                                              // mTLS connections remembered
    autoCreateEntries: true,                                                  // Invent a registration entry on first sight
    requireSecurityHeader: true,                                              // Require the workload.spiffe.io header
    trustLocalSocket: true,                                                   // Trust the SPIRE Server API socket as local
    adminIds: "",                                                             // Administrator SPIFFE IDs
    brokers: "",                                                              // SPIFFE Broker API: authorized brokers
    clockSkew: 60,                                                            // Clock skew (s)
    attestWorkloads: true,                                                    // Match Workload API callers on selectors (off: development only)
    acceptAssertedSelectors: false,                                           // Believe selectors a workload asserts (development only)
    maxEntries: 500,                                                          // Maximum registration entries
    maxAgents: 200,                                                           // Maximum attested agents
    maxFederatedBundles: 32,                                                  // Maximum federated bundles
    bundlePath: "/spiffe/bundle",                                             // Bundle endpoint path; restart to apply
    workloadSocketEnabled: true,                                              // Workload API on a Unix socket; restart to apply
    workloadSocket: "/tmp/spire-agent/public/api.sock",                       // Workload API socket path; restart to apply
    workloadPort: 8092,                                                       // Workload API TCP port; restart to apply
    workloadTcpSourceAuthenticated: false,                                    // Workload API TCP: the network authenticates source addresses; restart to apply
    serverPort: 8181,                                                         // SPIRE Server API TCP port; restart to apply
    serverSocketEnabled: false,                                               // SPIRE Server API on a Unix socket; restart to apply
    serverSocket: "/tmp/spire-server/private/api.sock",                       // SPIRE Server API socket path; restart to apply
    brokerPort: 0,                                                            // SPIFFE Broker API TCP port; restart to apply
    grpcHost: "0.0.0.0"                                                       // gRPC bind address; restart to apply
  },

  // --- Cluster ---------------------------------------------------------
  cluster: {
    mode: "auto",                   // Cluster mode; restart to apply
    nodeName: "",                   // Node name; restart to apply
    nodeSnapshotRetentionHours: 24, // Keep a gone node's snapshot (hours)
    heartbeatMs: 2000,              // Heartbeat interval (ms); restart to apply
    nodeTtlMs: 30000,               // Node lifetime (ms); restart to apply
    acceptMissingCapabilities: "",  // Capabilities accepted as missing; restart to apply
    secretRotationDays: 90,         // Rotate the shared secrets every (days)
    secretOverlapS: 86400           // Accept a rotated shared secret for (seconds)
  },

  // --- Cells -----------------------------------------------------------
  cells: {
    id: "",                         // This cell; restart to apply
    jurisdiction: "",               // This cell's jurisdiction; restart to apply
    peers: "",                      // The other cells; restart to apply
    port: 8446,                     // Inter-cell port; restart to apply
    hostname: "",                   // This cell's inter-cell host name; restart to apply
    consoleUrl: "",                 // This cell's own console address; restart to apply
    relayTimeoutMs: 10000,          // Inter-cell request timeout (ms)
    maxAnswerBytes: 16777216,       // Largest inter-cell answer (bytes)
    deliveryAttempts: 12,           // Inter-cell delivery attempts
    deliveryBackoffMs: 2000,        // Inter-cell delivery backoff (ms)
    deliveryRetentionS: 86400,      // Inter-cell delivery retention (s)
    deliveryMaxRows: 100000,        // Inter-cell deliveries held
    deliveryConcurrency: 8,         // Inter-cell deliveries at once
    deliverySummaryS: 300,          // Inter-cell delivery summary interval (s)
    deliverySweepS: 30,             // Inter-cell delivery sweep interval (s)
    homeUnreachable: "fail-closed", // When a person's home cell cannot be reached
    failOpenGraceS: 900,            // Fail-open grace (s)
    subjectCheckS: 60,              // Subject state check interval (s)
    homeCell: "",                   // Default home cell for new people
    jurisdictions: "",              // Jurisdictions people may be homed in
    permittedTransfers: "",         // Transfers this realm permits
    hardGeofence: false             // Refuse rather than relay
  },

  // --- Signing keys ----------------------------------------------------
  signing: {
    rotationIntervalDays: 90,            // Rotate each signing key every (days)
    credentialRotationIntervalDays: 365, // Rotate the credential signing key every (days)
    retiredKeyGraceDays: 0,              // Keep a retired key verifying for (days)
    revokedKeyGraceLimitHours: 24        // Stop trusting a revoked signing key after (hours)
  },

  // --- Scheduler -------------------------------------------------------
  scheduler: {
    enabled: true,        // Run scheduled jobs
    tickS: 15,            // How often the leader looks for due jobs (seconds)
    runHistoryCount: 100, // Runs kept per job
    runHistoryHours: 1,   // Runs kept for (hours)
    disabledJobs: "",     // Jobs switched off
    runTimeoutS: 600,     // The longest a run may take (seconds)
    maxConcurrentRuns: 0, // Most runs going at once
    niceBusyThreshold: 8, // A busy worker's requests in flight
    niceLagMs: 200,       // A busy worker's event-loop delay
    niceMaxDeferS: 300    // Longest a run waits for a busy worker
  },

  // --- Attribute sources -----------------------------------------------
  attributeSources: {
    hostPatterns: "",  // Hosts an attribute source may name
    refreshBatch: 200, // People per scheduled refresh
    poolSize: 4        // Connections per source
  },

  // --- Mail ------------------------------------------------------------
  mail: {
    transport: "default",                                                       // Mail transport
    from: "",                                                                   // From address
    fromName: "",                                                               // From display name
    smtpPreset: "custom",                                                       // SMTP preset
    smtpHost: "",                                                               // SMTP host
    smtpPort: 587,                                                              // SMTP port
    smtpTls: "starttls",                                                        // SMTP TLS
    smtpCaFile: "",                                                             // SMTP trust anchor file
    smtpServerName: "",                                                         // SMTP certificate name
    smtpAuth: "none",                                                           // SMTP authentication
    smtpUser: "",                                                               // SMTP username
    smtpPasswordProvider: "none",                                               // Where the SMTP password is read from
    smtpPasswordRef: "",                                                        // The SMTP password's location
    smtpPasswordField: "",                                                      // The SMTP password's field
    smtpClientCertFile: "",                                                     // SMTP client certificate file
    smtpClientKeyFile: "",                                                      // SMTP client key file
    dkimDomain: "",                                                             // DKIM signing domain
    dkimSelector: "",                                                           // DKIM selector
    dkimAlgorithm: "rsa-sha256",                                                // DKIM algorithm
    dkimKeyProvider: "none",                                                    // Where the DKIM private key is read from
    dkimKeyRef: "",                                                             // The DKIM private key's location
    dkimKeyField: "",                                                           // The DKIM private key's field
    dkimNextSelector: "",                                                       // The next DKIM selector
    dkimNextKeyField: "",                                                       // The next DKIM private key's field
    dkimSwitchAt: "",                                                           // Sign with the next DKIM selector from
    sesRegion: "",                                                              // Amazon SES region
    sesConfigurationSet: "",                                                    // Amazon SES configuration set
    acsEndpoint: "",                                                            // Azure Communication Services endpoint
    acsAuth: "managed-identity",                                                // Azure Communication Services authentication
    acsConnectionStringProvider: "none",                                        // Where the Azure connection string is read from
    acsConnectionStringRef: "",                                                 // The Azure connection string's location
    acsConnectionStringField: "",                                               // The Azure connection string's field
    gmailSender: "",                                                            // Gmail API mailbox
    gmailKeyProvider: "none",                                                   // Where the Gmail service account key is read from
    gmailKeyRef: "",                                                            // The Gmail service account key's location
    gmailKeyField: "",                                                          // The Gmail service account key's field
    deliverS: 15,                                                               // Outbox sweep (seconds)
    attempts: 5,                                                                // Delivery attempts
    backoffS: 60,                                                               // Retry backoff (seconds)
    timeoutMs: 30000,                                                           // Send timeout (ms)
    leaseMs: 120000,                                                            // Attempt lease (ms)
    concurrency: 4,                                                             // Sends in flight
    retentionS: 604800,                                                         // Outbox retention (seconds)
    maxRows: 10000,                                                             // Outbox rows per realm
    ratePerRecipient: 20,                                                       // Messages per recipient per window
    ratePerCategory: 5,                                                         // Messages per recipient per category per window
    rateWindowS: 3600,                                                          // Rate window (seconds)
    dedupWindowS: 600,                                                          // Duplicate suppression window (seconds)
    encryptionRequired: "",                                                     // Messages that must be encrypted
    smimeContentEncryption: "aes256-gcm",                                       // S/MIME content encryption
    selfServiceReset: true,                                                     // Self-service password reset
    resetRequiresVerifiedAddress: true,                                         // Self-service reset needs a verified address
    resetRequiresBackupCode: true,                                              // Self-service reset needs a recovery code
    verificationTtlMinutes: 1440,                                               // Address verification link lifetime (minutes)
    securityNotices: true,                                                      // Security notices
    credentialChangeNotices: true,                                              // Credential change notices
    notifyAdministrators: true,                                                 // Tell administrators of system acts
    signInAlerts: true,                                                         // Sign-in alerts
    signInAlertLevel: "MEDIUM",                                                 // Sign-in alert level
    signInAlertWindowS: 86400,                                                  // Sign-in alert window (seconds)
    secondFactorAlertWindowS: 3600,                                             // Refused second factor alert window (seconds)
    expiryReminders: true,                                                      // Credential expiry reminders
    expiryReminderDays: "30,7,1",                                               // Credential expiry reminder days
    expiryReminderKinds: "certificate,piv,smime,tls-client,signin-certificate"  // Credentials an expiry reminder names
  },

  // --- Reporting -------------------------------------------------------
  report: {
    syncMaxRows: 500,                  // Synchronous report row cap
    syncMaxBytes: 1000000,             // Synchronous report byte cap
    syncMaxMs: 10000,                  // Synchronous report time cap (milliseconds)
    asyncMaxMs: 120000,                // Report job time cap (milliseconds)
    asyncMaxRows: 100000,              // Report job row cap
    asyncMaxBytes: 32000000,           // Report job byte cap
    pdfMaxRows: 2000,                  // PDF report row cap
    pdfMaxPages: 100,                  // PDF report page cap
    maxConcurrentPerRealm: 2,          // Report jobs running per realm
    maxConcurrentPerSubject: 1,        // Report jobs running per person
    actWindowS: 600,                   // Report act window (seconds)
    burstWindowS: 10,                  // Report burst window (seconds)
    artifactsPerPerson: 20,            // Report results kept per person
    artifactBytesPerPerson: 256000000, // Report result bytes kept per person
    artifactRetentionS: 86400,         // How long a report result is kept (seconds)
    jobRetentionS: 604800              // How long a report job row is kept (seconds)
  },

  // --- Portal pages ----------------------------------------------------
  portalPages: {
    "section.owned": true,            // Show Resources I own
    "section.sharing": true,          // Show Sharing
    "section.signIn": true,           // Show How I sign in
    overview: true,                   // Show Overview
    "overview.updateCore": false,     // Update core LDAP attributes
    "overview.updateExtended": false, // Update extended LDAP attributes
    applications: true,               // Show Applications
    signals: true,                    // Show Security activity
    signIns: true,                    // Show Recent sign-ins
    consents: true,                   // Show Consents
    gnap: true,                       // Show GNAP grants
    email: true,                      // Show Email
    pseudonyms: true,                 // Show Sign-in names
    claimLanguages: true,             // Show Claim languages
    selfService: true,                // Show Self-service
    ownedRoles: true,                 // Show Roles you own
    ownedGroups: true,                // Show Groups you own
    ownedServiceAccounts: true,       // Show Service accounts you own
    ownedApplications: true,          // Show Applications you own
    shared: true,                     // Show What I share
    sharedWithMe: true,               // Show Shared with me
    password: true,                   // Show Password
    keys: true,                       // Show Passkeys
    tokensAndKeys: true,              // Show Tokens and keys
    mfa: true,                        // Show Authenticator app
    signingKey: true,                 // Show Signing keys
    certificates: true,               // Show Certificates
    appPasswords: true,               // Show App passwords
    kerberos: true,                   // Show Kerberos
    delegate: true,                   // Show Who may act for you
    selfIssued: true,                 // Show Self-issued IDs
    wallet: true,                     // Show Add to your wallet
    devices: true,                    // Show Devices
    ciba: true,                       // Show Sign-in requests
    accessRequests: true,             // Show Access requests
    accessRequest: true,              // Show Your access requests
    agents: true,                     // Show Agents
    agentApprovals: true,             // Show Agent approvals
    agentNotifications: true,         // Show Agent notifications
    agentHosts: true,                 // Show Agent hosts
    agentDelegations: true,           // Show Agent delegations
    agentSponsorships: true,          // Show Agent sponsorships
    agentSupervision: true,           // Show Agent supervision
    device: true,                     // Show Sign in a device
    claimSources: true,               // Show Claim sources
    connectedAccounts: true           // Show Connected accounts
  },

  // --- Transactions ----------------------------------------------------
  transactions: {
    defaultTtlS: 600,              // Default transaction lifetime (seconds)
    maxTtlS: 3600,                 // Longest transaction lifetime (seconds)
    bodyRetentionS: 86400,         // How long a finished transaction keeps its body (seconds)
    tombstoneRetentionS: 31622400, // How long a transaction tombstone is kept (seconds)
    maxLive: 100000,               // Live transactions kept
    maxTombstones: 5000000,        // Transaction tombstones kept
    pendingRetireS: 900,           // When an unsettled redemption becomes unknown (seconds)
    createsPerSubject: 60,         // Transaction identifiers created per person per window
    createWindowS: 60              // Transaction create window (seconds)
  },

  // --- Self-service ----------------------------------------------------
  selfService: {
    enabled: false,                       // Self-service
    nativeRegistration: false,            // Native self-registration
    socialRegistration: false,            // Social self-registration
    identityLinking: false,               // Identity linking
    profileManagement: false,             // Profile management
    authenticationManagement: false,      // Authentication management
    emailVerificationRequired: false,     // Email verification required
    administratorApprovalRequired: false, // Administrator approval required
    termsAcceptanceRequired: false,       // Terms acceptance required
    privacyConsentRequired: false,        // Privacy consent required
    marketingConsent: false,              // Offer marketing consent
    reacceptance: false,                  // Ask again when terms change
    botProtection: false,                 // Bot protection
    accountDeletion: false,               // Account deletion
    sessionManagement: false,             // Session management
    risk: false,                          // Registration risk
    defaultAccountStatus: "inactive",     // Default account status
    defaultRoles: "",                     // Default roles
    defaultGroups: "",                    // Default groups
    registrationExpiration: 1440,         // Incomplete registration lifetime (minutes)
    maxPendingRegistrations: 200,         // Unactivated registrations at most
    maxSignupsPerHour: 500,               // Native sign-ups per hour at most
    maxSignupsPerHourPerClient: 10,       // Native sign-ups per hour per client at most
    allowedEmailDomains: "",              // Allowed email domains
    requiredAttributes: "",               // Required attributes
    identitiesPerProvider: 1,             // Identities per provider
    deletionRetentionDays: 30,            // Deletion retention (days)
    attemptsPerAddress: 10,               // Registration attempts per address
    termsVersion: "",                     // Terms version
    termsUrl: "",                         // Terms URL
    privacyVersion: "",                   // Privacy notice version
    privacyUrl: ""                        // Privacy notice URL
  },

  // --- Agents ----------------------------------------------------------
  agents: {
    requireAttestation: false,              // Require a current attestWorkload digest
    unassessedRisk: "LOW",                  // Risk of an agent nobody assessed
    operationClasses: "",                   // Classes of operations
    neverOperations: "",                    // Operations no agent may do
    neverResources: "",                     // Resources no agent may use
    reviewIntervalDays: 0,                  // Review agents every (days)
    accountablePerson: "",                  // Person who answers for the agents
    registrationSponsor: "",                // Person who answers for agents that register themselves
    registrationsWaiting: 20,               // Most registered agents that wait
    auditTrailExport: false,                // Export an agent's audit trail (draft-sharif-agent-audit-trail-12)
    decisionRetentionDays: 30,              // Keep decisions about agents (days)
    decisionsKept: 10000,                   // Most decisions about agents kept
    personDelegationDepth: 2,               // Most agents in a row a person may allow
    approvalLifetimeS: 3600,                // Approval request lifetime (seconds)
    approvalAuthenticationAgeS: 300,        // Oldest sign-in that may approve (seconds)
    approvedTokenLifetimeS: 300,            // Approved transaction token lifetime (seconds)
    approvalCarriesToDownstreamActor: true, // An approval carries over to the downstream delegation actor
    transactionTokenLifetimeS: 300          // Transaction Token lifetime (seconds)
  },

  // --- Listener: Main port ---------------------------------------------
  listenerMain: {
    minVersion: "inherit",                    // Main port: minimum TLS version; restart to apply
    disableTls12: "inherit",                  // Main port: disable TLS 1.2
    ciphers: "",                              // Main port: tLS 1.2 cipher list; restart to apply
    tls13CipherSuites: "",                    // Main port: tLS 1.3 cipher suites
    pqcOnly: "inherit",                       // Main port: post-quantum safe only
    groups: "",                               // Main port: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "",                  // Main port: tLS signature algorithms; restart to apply
    trustAnchorsFile: "",                     // Main port: client certificate trust anchors file; restart to apply
    trustIssuedClientCertificates: "inherit", // Main port: trust TLS client certificates issued on the user portal; restart to apply
    sessionTimeoutS: -1,                      // Main port: tLS session lifetime (s)
    sessionCacheSize: -1,                     // Main port: tLS session cache size (sessions)
    keepAliveTimeoutS: -1,                    // Main port: idle connection kept for (s)
    headersTimeoutS: -1,                      // Main port: request header timeout (s)
    maxRequestsPerSocket: -1,                 // Main port: requests per connection
    maxConnections: -1,                       // Main port: open connections at most
    maxHeaderBytes: -1,                       // Main port: request headers at most (bytes)
    http2: "inherit",                         // Main port: offer HTTP/2
    http2MaxConcurrentStreams: -1             // Main port: streams per HTTP/2 connection
  },

  // --- Listener: LDAPS -------------------------------------------------
  listenerLdaps: {
    minVersion: "inherit",                    // LDAPS: minimum TLS version; restart to apply
    disableTls12: "inherit",                  // LDAPS: disable TLS 1.2
    ciphers: "",                              // LDAPS: tLS 1.2 cipher list; restart to apply
    tls13CipherSuites: "",                    // LDAPS: tLS 1.3 cipher suites
    pqcOnly: "inherit",                       // LDAPS: post-quantum safe only
    groups: "",                               // LDAPS: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "",                  // LDAPS: tLS signature algorithms; restart to apply
    trustAnchorsFile: "",                     // LDAPS: client certificate trust anchors file; restart to apply
    trustIssuedClientCertificates: "inherit", // LDAPS: trust TLS client certificates issued on the user portal; restart to apply
    sessionTimeoutS: -1,                      // LDAPS: tLS session lifetime (s)
    sessionCacheSize: -1                      // LDAPS: tLS session cache size (sessions)
  },

  // --- Listener: Protocol debugger -------------------------------------
  listenerDebugger: {
    minVersion: "inherit",                    // Protocol debugger: minimum TLS version; restart to apply
    disableTls12: "inherit",                  // Protocol debugger: disable TLS 1.2
    ciphers: "",                              // Protocol debugger: tLS 1.2 cipher list; restart to apply
    tls13CipherSuites: "",                    // Protocol debugger: tLS 1.3 cipher suites
    pqcOnly: "inherit",                       // Protocol debugger: post-quantum safe only
    groups: "",                               // Protocol debugger: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "",                  // Protocol debugger: tLS signature algorithms; restart to apply
    trustAnchorsFile: "",                     // Protocol debugger: client certificate trust anchors file; restart to apply
    trustIssuedClientCertificates: "inherit", // Protocol debugger: trust TLS client certificates issued on the user portal; restart to apply
    sessionTimeoutS: -1,                      // Protocol debugger: tLS session lifetime (s)
    sessionCacheSize: -1,                     // Protocol debugger: tLS session cache size (sessions)
    keepAliveTimeoutS: -1,                    // Protocol debugger: idle connection kept for (s)
    headersTimeoutS: -1,                      // Protocol debugger: request header timeout (s)
    maxRequestsPerSocket: -1,                 // Protocol debugger: requests per connection
    maxConnections: -1,                       // Protocol debugger: open connections at most
    maxHeaderBytes: -1,                       // Protocol debugger: request headers at most (bytes)
    http2: "inherit",                         // Protocol debugger: offer HTTP/2
    http2MaxConcurrentStreams: -1             // Protocol debugger: streams per HTTP/2 connection
  },

  // --- Listener: SPIRE Server API --------------------------------------
  listenerSpiffeServer: {
    minVersion: "inherit",   // SPIRE Server API: minimum TLS version; restart to apply
    disableTls12: "inherit", // SPIRE Server API: disable TLS 1.2
    ciphers: "",             // SPIRE Server API: tLS 1.2 cipher list; restart to apply
    tls13CipherSuites: "",   // SPIRE Server API: tLS 1.3 cipher suites
    pqcOnly: "inherit",      // SPIRE Server API: post-quantum safe only
    groups: "",              // SPIRE Server API: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "", // SPIRE Server API: tLS signature algorithms; restart to apply
    sessionTimeoutS: -1      // SPIRE Server API: tLS session lifetime (s)
  },

  // --- Listener: SPIFFE Broker API -------------------------------------
  listenerSpiffeBroker: {
    minVersion: "inherit",   // SPIFFE Broker API: minimum TLS version; restart to apply
    disableTls12: "inherit", // SPIFFE Broker API: disable TLS 1.2
    ciphers: "",             // SPIFFE Broker API: tLS 1.2 cipher list; restart to apply
    tls13CipherSuites: "",   // SPIFFE Broker API: tLS 1.3 cipher suites
    pqcOnly: "inherit",      // SPIFFE Broker API: post-quantum safe only
    groups: "",              // SPIFFE Broker API: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "", // SPIFFE Broker API: tLS signature algorithms; restart to apply
    sessionTimeoutS: -1      // SPIFFE Broker API: tLS session lifetime (s)
  },

  // --- Listener: Channel between cells ---------------------------------
  listenerCell: {
    tls13CipherSuites: "",   // Channel between cells: tLS 1.3 cipher suites
    pqcOnly: "inherit",      // Channel between cells: post-quantum safe only
    groups: "",              // Channel between cells: tLS key-exchange groups; restart to apply
    signatureAlgorithms: "", // Channel between cells: tLS signature algorithms; restart to apply
    sessionTimeoutS: -1,     // Channel between cells: tLS session lifetime (s)
    sessionCacheSize: -1     // Channel between cells: tLS session cache size (sessions)
  },

  // --- Listener: Revocation (plain HTTP) -------------------------------
  listenerRevocation: {
    keepAliveTimeoutS: -1,    // Revocation (plain HTTP): idle connection kept for (s)
    headersTimeoutS: -1,      // Revocation (plain HTTP): request header timeout (s)
    maxRequestsPerSocket: -1, // Revocation (plain HTTP): requests per connection
    maxConnections: -1,       // Revocation (plain HTTP): open connections at most
    maxHeaderBytes: -1        // Revocation (plain HTTP): request headers at most (bytes)
  },
};

module.exports = config;
