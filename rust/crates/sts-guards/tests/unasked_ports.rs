// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD. A PORT THAT ANSWERS WITHOUT LOOKING IS WRITTEN DOWN.
//!
//! A crate asks its questions through ports, and a binary fills them. A port
//! filled with one that always says yes compiles, passes every test of the
//! crate that asks, and lets everybody in: the sign-in's issuance gate was
//! filled that way, so an application's required role refused nobody at the
//! sign-in. Nothing at run time shows it, because the answer is a proper
//! one.
//!
//! So this finds every method of an implementation (and every default of a
//! trait) that reads neither its arguments nor itself, and holds it to the
//! list below with what that answer lets through. **A refusal is not on the
//! list**: an `Err`, `missing(…)`, `not_ported(…)` and `"ok": false` stop
//! the caller, which is what a port with nothing behind it does. A method
//! that answers nothing at all is here too, since a signal sent to it is
//! lost.
//!
//! A new entry says who asks and why the answer is right for them, or what
//! is missing until it is filled (`UNTIL FILLED`).
//!
//! THE SECOND LIST IS OF SLOTS. A port may be filled after its reader is
//! built, or never, and then the reader answers for it. Every function that
//! reads a slot and does not refuse where it is empty is in `UNFILLED`, with
//! why that answer is safe.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, listed, ratchet, SourceFile, Workspace};

/// `file|Trait for Type`, the methods that answer without looking, and why.
const UNASKED: &[(&str, &str, &str)] = &[
    (
        "crates/sts-pki/src/authority/rows.rs|RowStore for MemoryRows",
        "changing",
        "Only in tests today. A row in memory is written at once, so no \
         operation has it half changed.",
    ),
    (
        "crates/sts-attribute-sources/src/postgres.rs|ToSql for AsText",
        "accepts encode_format",
        "How the key travels: as text, whatever the column is; the server \
         converts it or refuses. It says nothing about what is allowed.",
    ),
    (
        "bins/sts-runtime/src/family_report/ports.rs|ApiPorts for Here",
        "photo",
        "No photos are kept in this runtime yet: no picture is named.",
    ),
    (
        "bins/sts-runtime/src/admin_person_mail.rs|MailFactorPorts for Factor",
        "allows active",
        "UNTIL FILLED: no sign-in offers a code or a link by mail, so none \
         is allowed.",
    ),
    (
        "bins/sts-runtime/src/mail.rs|LinkBases for MainListener",
        "advertised_base",
        "No application has a listener of its own: every link is to the main \
         one.",
    ),
    (
        "crates/sts-credentials/src/ports.rs|AccountSignals for NoSignals",
        "recovery_information_changed credential_change_required \
         recovery_activated",
        "Only where the binary gives nobody to tell; the runtime gives one.",
    ),
    (
        "crates/sts-mgmt-api/src/router.rs|PasswordScreen for NoPasswordScreen",
        "screen",
        "Only where the binary gives no screen; the runtime gives the breached \
         passwords.",
    ),
    (
        "bins/sts-runtime/src/devices.rs|Devices for Recogniser",
        "client_hello",
        "UNTIL FILLED: nothing is known of a connection's client hello, \
         which only the risk of a sign-in reads.",
    ),
    (
        "crates/sts-devices/src/register.rs|trait World",
        "hold_key",
        "a default: a register of one process claims a key from nobody. The \
         runtime's claims it.",
    ),
    (
        "bins/sts-runtime/src/admin_policies.rs|PolicyDirectory for ConsolePolicies",
        "installed",
        "The tree is made with its containers.",
    ),
    (
        "bins/sts-runtime/src/admin_policies.rs|PolicyEnvironment for ConsolePolicies",
        "destination_count passkey_clients_act",
        "The first is `not known`, which draws no warning; the second refuses.",
    ),
    (
        "bins/sts-runtime/src/mail.rs|AccountEffects for MailChannel",
        "note_revoking_write",
        "Node's note makes an answer wait for the store. Here every answer \
         that wrote does, inside a unit of work and without one, and an act \
         that is undone takes its writes back and is answered as undone.",
    ),
    (
        "bins/sts-runtime/src/admin_api.rs|SetupPorts for Setup",
        "listeners_of advertised_base",
        "Addresses drawn on a page.",
    ),
    (
        "bins/sts-runtime/src/admin_identity.rs|Records for IdentityRecords",
        "revoke_session_tokens note_activity note_key_enrolled",
        "Only ever behind two others: `SessionTokens` revokes, and the \
         `IdentityFunnel` files the activity with the account review \
         (a_sign_in_and_a_session_in_use_are_activity) and makes the entry \
         of a person whose first passkey this is; no authentication, so \
         nothing is counted here.",
    ),
    (
        "bins/sts-runtime/src/family_account.rs|AccountPorts for Account",
        "photo_path custom_attributes",
        "A photo and custom attributes, drawn as none.",
    ),
    (
        "bins/sts-runtime/src/conditional_access.rs|Rows for Rows",
        "new_key",
        "Draws the key of a new row, which depends on nothing it is given.",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|IssuanceFacts for Facts",
        "kerberos_service_of",
        "UNTIL FILLED: no application is a Kerberos service's.",
    ),
    (
        "bins/sts-runtime/src/family_kerberos.rs|TrustRecords for NoTrusts",
        "open",
        "No trust is held, so a cross-realm ticket is refused.",
    ),
    (
        "bins/sts-runtime/src/family_kerberos/policy.rs|KdcDelegation for RealmDelegation",
        "certificate",
        "UNTIL FILLED: a certificate names nobody, which refuses.",
    ),
    (
        "bins/sts-runtime/src/family_kerberos/register.rs|RoleDirectory for RoleEntries",
        "write_role delete_role resolve_owner ensure_group",
        "The write half of a port asked here for reads; nothing is written.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/ports.rs|People for Directory",
        "proven enrolled owner_of",
        "UNTIL FILLED: nobody enrolled a DID, so no proof matches one.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/ports.rs|KemRecipients for NoKem",
        "fits need",
        "UNTIL FILLED: no such key is offered, and none fits.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/ports.rs|HostedKeys for NoneHosted",
        "proof_key",
        "UNTIL FILLED: a proof by a did:web published here is refused.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/ports.rs|RealmDids for OwnDids",
        "hosted",
        "UNTIL FILLED: a person's did:web is not found.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/verifier_ports.rs|IssuerSignatures for IssuerKeys",
        "hosted_key",
        "None sends the caller to the published document.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/verifier_ports.rs|SubjectRegister for NoSubjects",
        "owner_of list pin",
        "UNTIL FILLED: no self-issued subject is anybody's, so none signs in.",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/verifier_ports.rs|WebDids for OthersDids",
        "hosted_key",
        "None sends the caller to the published document.",
    ),
    (
        "bins/sts-runtime/src/family_policy.rs|PolicyDirectory for PolicyReads",
        "installed write delete groups_naming_policy people_naming_policy holders",
        "The write half of a port asked here for reads; a write says that it \
         was not made. Every container is there.",
    ),
    (
        "bins/sts-runtime/src/family_policy.rs|ApplicationRegister for PolicyReads",
        "naming_policy",
        "No application names an attribute policy.",
    ),
    (
        "bins/sts-runtime/src/family_policy.rs|PolicyEnvironment for PolicyReads",
        "recovers_weaker_than_passkeys mail_available destination_count \
         service_accounts_naming offers_post_quantum passkey_clients_act",
        "Facts that no policy read here asks for.",
    ),
    (
        "bins/sts-runtime/src/family_ssf/own.rs|SurfaceRealm for Here",
        "end_sessions",
        "The surfaces are static and hold no session.",
    ),
    (
        "bins/sts-runtime/src/listeners.rs|AdvertisedBase for AdvertisedListeners",
        "advertised_base",
        "No address is configured on this listener.",
    ),
    (
        "bins/sts-runtime/src/oauth.rs|RoleDirectory for RoleEntries",
        "write_role delete_role resolve_owner ensure_group",
        "The write half of a port asked here for reads; nothing is written.",
    ),
    (
        "bins/sts-runtime/src/realm_chooser.rs|SurfaceGates for RealmChooser",
        "elsewhere",
        "There is no other cell to send a browser to.",
    ),
    (
        "bins/sts-runtime/src/solo.rs|Cluster for SoloCluster",
        "step_down",
        "One node has no lead to give up.",
    ),
    (
        "crates/sts-audit/src/export/mod.rs|SecretBox for NoSealing",
        "seal open",
        "An error, in a type of its own.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|PolicyDirectory for PasskeyProfiles",
        "write delete groups_naming_policy group_references \
         people_naming_policy holders",
        "The write half and the listings, which no door asks for.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|ApplicationRegister for PasskeyProfiles",
        "naming_policy",
        "A listing for a page; no door asks for it.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|PolicyEnvironment for PasskeyProfiles",
        "mail_available destination_count service_account_reference \
         service_accounts_naming is_service_account offers_post_quantum \
         offered_attributes passkey_clients_act",
        "Facts a save is judged by; `service_accounts.rs` reads the reference \
         from the entry.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|KeyPorts for KeyStore",
        "learned_entry lookup_authenticator",
        "UNTIL FILLED: no metadata, so an authenticator is unknown; what \
         requires a known one refuses.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|Metadata for NoMetadata",
        "lookup_authenticator_by",
        "UNTIL FILLED: as `KeyPorts for KeyStore`.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|AndroidStatus for NoMetadata",
        "lookup_attestation_serials",
        "`checked: false`; a mode that wants the check refuses.",
    ),
    (
        "crates/sts-authn-api/src/passkey_wiring.rs|Revocation for NoMetadata",
        "verdict_for",
        "UNTIL FILLED: an attestation certificate's revocation is not asked, \
         and null refuses nothing.",
    ),
    (
        "crates/sts-authn-api/src/ports.rs|trait SignInFacts",
        "keyed_digest",
        "a default: no digest, and no record is kept under one.",
    ),
    (
        "crates/sts-authn-api/src/wiring.rs|Devices for Unconfigured",
        "recognize client_hello",
        "UNTIL FILLED: no device is recognised.",
    ),
    (
        "crates/sts-authn-api/src/wiring.rs|Records for Unconfigured",
        "revoke_session_tokens note_activity",
        "Only where the binary gives no register; the runtime gives one.",
    ),
    (
        "crates/sts-authn-api/src/wiring.rs|DeviceBinding for Unconfigured",
        "offer honours note_skipped binding_of",
        "UNTIL FILLED: no session is bound to a device.",
    ),
    (
        "crates/sts-cache/src/registry.rs|trait Descriptor",
        "eject tally",
        "a default: a cache with nothing to eject or count.",
    ),
    (
        "crates/sts-cluster/src/scheduler.rs|trait Cluster",
        "lease",
        "a default: no lease to show.",
    ),
    (
        "crates/sts-cluster/src/scheduler.rs|trait Claims",
        "is_claimed",
        "a default: an error, in a boxed future.",
    ),
    (
        "crates/sts-cluster/src/scheduler.rs|trait RunHistory",
        "newest_runs",
        "a default: no runs to show.",
    ),
    (
        "crates/sts-cluster/src/scheduler/load.rs|trait Loads",
        "note_lag",
        "a default: nobody keeps the figure.",
    ),
    (
        "crates/sts-core/src/cells.rs|Settle for Checked",
        "settle",
        "The later unit is refused, whatever the row.",
    ),
    (
        "crates/sts-core/src/cells.rs|Settle for LaterStands",
        "settle",
        "Declared per store, with its reason.",
    ),
    (
        "crates/sts-core/src/realm_lifecycle.rs|trait Retirer",
        "mark announce deliver",
        "a default: no other node to tell.",
    ),
    (
        "crates/sts-core/src/realm_store.rs|trait Reconcile",
        "remove",
        "a default: nothing kept outside the store.",
    ),
    (
        "crates/sts-core/src/secrets/aws.rs|RemoteKek for AwsKms",
        "is_stale",
        "KMS names the key in the ciphertext, so none is stale.",
    ),
    (
        "crates/sts-core/src/windows.rs|SharedWindows for Unshared",
        "count peek clear",
        "One process counts alone and says so; the runtime shares the store's.",
    ),
    (
        "bins/sts-runtime/src/family_gnap/service.rs|ApprovalPorts for World",
        "owner_is_here",
        "UNTIL FILLED by the cells: a request may wait where its owner never sees it. Nothing is granted by it.",
    ),
    (
        "bins/sts-runtime/src/family_gnap/service.rs|Service for World",
        "device_thumbprints",
        "UNTIL FILLED by the device register: a lost device takes no grant with it.",
    ),
    (
        "bins/sts-runtime/src/family_gnap/service.rs|SubjectPorts for World",
        "verify_own_assertion",
        "Refused: an assertion presented for a subject is not read.",
    ),
    (
        "bins/sts-runtime/src/family_gnap/tokens.rs|BiscuitEngine for NoEngine",
        "mint authorize attenuate",
        "Refused, by the function each calls.",
    ),
    (
        "bins/sts-runtime/src/family_gnap/tokens.rs|ZcapEngine for NoEngine",
        "delegate verify method",
        "Refused, by the function each calls.",
    ),
    (
        "crates/sts-credentials/src/ports.rs|trait CredentialDirectory",
        "entry_uuids read_activation read_password_reset_expiry",
        "a default: overridden by `DirectoryPorts`.",
    ),
    (
        "crates/sts-credentials/src/ports.rs|trait AccountSignals",
        "certificate_changed credential_changed credential_compromised",
        "a default: nobody listens.",
    ),
    (
        "crates/sts-credentials/src/ports.rs|trait Observers",
        "hashed",
        "a default: nobody listens.",
    ),
    (
        "crates/sts-credentials/src/webauthn/enrolment.rs|trait KeyPorts",
        "user_handle_owner",
        "a default: overridden by `KeyStore`.",
    ),
    (
        "crates/sts-credentials/src/webauthn/policy.rs|trait PolicySource",
        "person_attribute_values",
        "a default: `Source` answers the attributes.",
    ),
    (
        "crates/sts-credentials/src/webauthn/trust.rs|trait AttestationPorts",
        "paranoid_path",
        "a default: none leaves the baseline check, which decides.",
    ),
    (
        "crates/sts-crypto/src/algorithms.rs|SignaturePolicy for AcceptAll",
        "accept_cause",
        "Until `Stack::build` installs the realm's; the algorithm's own rules \
         hold.",
    ),
    (
        "crates/sts-directory/src/ports.rs|PersonRules for DefaultPersonRules",
        "population_language service_account_reference_refusal \
         service_account_requires_owner",
        "UNTIL FILLED: a policy reference that names nothing is not refused \
         at the write.",
    ),
    (
        "crates/sts-enroll/src/monitor.rs|RemoteRows for Alone",
        "remote_rows",
        "One process has no other's rows.",
    ),
    (
        "crates/sts-http/src/cors.rs|CorsApplications for NoApplications",
        "origins_for_client",
        "No origin is allowed.",
    ),
    (
        "crates/sts-http/src/lib.rs|trait Routes",
        "methods",
        "a default: the router asks each route.",
    ),
    (
        "crates/sts-http/src/shell.rs|LocaleDefaults for EnglishDefault",
        "default_locale_for",
        "A language.",
    ),
    (
        "crates/sts-http/src/surfaces.rs|SurfaceGates for NoGates",
        "before_shell callback_refused elsewhere",
        "A surface built without gates; the runtime installs `RealmChooser`.",
    ),
    (
        "crates/sts-logout/src/wiring.rs|BackchannelPort for Unported",
        "plan dispatch deliveries_for summarize render",
        "UNTIL FILLED: no back-channel notice at a sign-out.",
    ),
    (
        "crates/sts-logout/src/wiring.rs|LdapPort for Unported",
        "drop_connections_for sign_out_across_cluster",
        "There is no LDAP connection to drop.",
    ),
    (
        "crates/sts-logout/src/wiring.rs|GnapPort for Unported",
        "is_live grants_held_by live_tokens_of end_grant holder_key_of",
        "UNTIL FILLED: a sign-out ends no grant.",
    ),
    (
        "crates/sts-logout/src/wiring.rs|UmaPort for Unported",
        "pcts_of delete_pct",
        "UNTIL FILLED: a sign-out drops no persisted claims token.",
    ),
    (
        "crates/sts-logout/src/wiring.rs|HostPort for Host",
        "subject_terminated person_signed_out",
        "UNTIL FILLED: nobody else hears that a person signed out.",
    ),
    (
        "crates/sts-mgmt-api/src/tls_connection.rs|ConnectionReads for NoConnections",
        "presented",
        "Nothing is said of a certificate: a page, and no door.",
    ),
    (
        "crates/sts-mgmt-api/src/gate.rs|trait GatePorts",
        "is_service_account write_grants",
        "a default: no program and no grant, the stricter reading of both.",
    ),
    (
        "crates/sts-policy/src/ports.rs|trait PolicyEnvironment",
        "draws_locale asks_after_sign_in",
        "Defaults that err towards a warning: about a page's language, and \
         that nobody is asked for an activity a post-login policy turns on. \
         Only a policy's description reads them.",
    ),
    (
        "crates/sts-oauth/src/assertion_grant.rs|trait AssertionIssuers",
        "relying_party consumer_services",
        "Defaults: overridden by the realm's issuers, and an audience or a \
         recipient nobody registered is not accepted.",
    ),
    (
        "crates/sts-oauth/src/assertion_grant.rs|AssertionIssuers for NoIssuers",
        "issuer",
        "No issuer is declared, so every assertion is refused.",
    ),
    (
        "crates/sts-oauth/src/authorize.rs|trait SignOn",
        "take_launch",
        "a default: overridden by the sessions.",
    ),
    (
        "crates/sts-oauth/src/authorize.rs|GatedScopes for NoGatedScopes",
        "asks_for_gated asks_for",
        "An endpoint built without a console; the runtime gives \
         `ConsoleClaim`.",
    ),
    (
        "crates/sts-oauth/src/client_auth.rs|trait AssertionHistory",
        "live",
        "a default: a count for a page.",
    ),
    (
        "crates/sts-oauth/src/client_auth.rs|trait AssertionKeys",
        "keys_of published open_xml registered_certificate names_client",
        "a default: what holds nothing refuses; the runtime overrides it.",
    ),
    (
        "crates/sts-oauth/src/clients.rs|trait Clients",
        "sighting allowed_response_modes_of allowed_scopes_of holds_permission \
         permission_defined_by permission_row permission_of is_client_id \
         native_sso_group \
         registered_target seeded setting_for declared_audiences \
         registered_by global_consents_of global_withdrawals_of ciba_mode_of \
         registered_client_name",
        "a default: overridden by `RegisterClients`.",
    ),
    (
        "crates/sts-oauth/src/delegation_policy.rs|DelegationDirectory for NoDelegationDirectory",
        "get for_client_id for_audience for_applies_to is_resource_server \
         required_roles_of roles_of delegation_facts",
        "Nobody is known, so nobody may delegate.",
    ),
    (
        "crates/sts-oauth/src/dpop.rs|trait ProofContext",
        "future_refusal",
        "a default: no profile is on; `DpopStores` overrides it.",
    ),
    (
        "crates/sts-oauth/src/logout_endpoint.rs|trait LogoutChannels",
        "deliveries_for render_deliveries",
        "a default: UNTIL FILLED: no back-channel notice at a sign-out.",
    ),
    (
        "crates/sts-oauth/src/secret_limit.rs|SharedWindows for Unshared",
        "count peek clear",
        "One process counts alone and says so; the runtime shares the store's.",
    ),
    (
        "crates/sts-oauth/src/jwks.rs|trait CertificateSources",
        "credential_signer",
        "A default: a key without a certificate. The realm's sources override \
         it, and leave a distrusted one out.",
    ),
    (
        "crates/sts-oauth/src/signin.rs|trait MechanismPolicy",
        "missing_for",
        "A default: overridden by the realm's policies, which name a policy \
         that is not held.",
    ),
    (
        "crates/sts-oauth/src/signin.rs|MechanismPolicy for EveryMechanism",
        "allowed_for",
        "UNTIL FILLED: every mechanism is OFFERED; what an application allows \
         is asked at the session's start and at issue.",
    ),
    (
        "crates/sts-oauth/src/used_assertions.rs|UsedStore for NoStore",
        "claim settle find list",
        "An error, in a boxed future: nothing can be claimed.",
    ),
    (
        "crates/sts-oauth/src/used_assertions.rs|Sealer for NoSealer",
        "seal open",
        "An error, in a type of its own.",
    ),
    (
        "crates/sts-oauth/src/userinfo.rs|ClaimDirectory for NoDirectory",
        "values_of",
        "No claim is answered.",
    ),
    (
        "crates/sts-registers/src/port.rs|trait Credentials",
        "consume_password_reset recovery_hold_required",
        "Defaults: overridden by the realm's credentials.",
    ),
    (
        "crates/sts-registers/src/applications/actions.rs|ActionPorts for NoActionPorts",
        "scope_warnings check_claim_names claim_selection",
        "UNTIL FILLED: warnings, drawn as none. The runtime has claims, and \
         without them no name is one.",
    ),
    (
        "crates/sts-registers/src/applications/checks/values.rs|ValueSources for NoSources",
        "check_claim_entries check_claim_names offered_asymmetric_jws_algs \
         permission_claims_problem policy_names",
        "For tests: each register of the runtime is given `Sources`.",
    ),
    (
        "crates/sts-registers/src/applications/env.rs|AppEnv for CoreEnv",
        "seal open",
        "None is `not sealed`; the runtime gives `SealingEnv`.",
    ),
    (
        "crates/sts-registers/src/applications/env.rs|AppEffects for NoEffects",
        "audit failure credential_changed certificate_changed \
         application_removed end_gnap_grants claims_fan_out scope_kept \
         certificate_registration_problem \
         xml_rsa_floor_problem dial_problem ssf_event_known \
         kerberos_accepts_realm",
        "Behind `AuditedEffects`, which answers the certificate. UNTIL \
         FILLED: a removed application ends no grant, and no signal is sent.",
    ),
    (
        "crates/sts-saml/src/sp_signature.rs|PinnedDoor for NoDoor",
        "pinned",
        "For a crate's tests; the runtime's is `Trust`.",
    ),
    (
        "crates/sts-scim/src/endpoint.rs|Cells for OneCell",
        "place",
        "One cell places everybody.",
    ),
    (
        "crates/sts-store/src/driver.rs|trait Driver",
        "adopt_data_keys load_minted read_minted_many read_minted_newest \
         purge_tombstones purge_expired_minted purge_minted \
         ensure_shared_secret advance_counter count_window peek_window \
         clear_window claim_used_assertion settle_used_assertion \
         find_used_assertion purge_used_assertions",
        "a default: a driver with no such table; both databases override it.",
    ),
    (
        "crates/sts-store/src/memory.rs|Driver for MemoryDriver",
        "save_directory save_realms save_overrides follow_realms",
        "Memory is the store, of one process.",
    ),
    (
        "crates/sts-store/src/ldif_driver.rs|Driver for LdifDriver",
        "follow_realms",
        "One process writes the files.",
    ),
    (
        "crates/sts-store/src/replication.rs|trait Applier",
        "prefetch",
        "a default: nothing to read ahead.",
    ),
    (
        "crates/sts-store/src/sealed_mariadb.rs|SealedEngine for MariadbDriver",
        "unindexed",
        "There is none: MariaDB's schema began with the index of the data \
         keys.",
    ),
    (
        "crates/sts-transactions/src/lib.rs|TokenSessions for NoSessions",
        "session_of",
        "Lets nothing through: a token without a session is given no \
         identifier. The server has the token register instead.",
    ),
    (
        "crates/sts-ws-trust/src/verification.rs|trait Directory",
        "met",
        "a default: nobody is made as they arrive.",
    ),
    (
        "crates/sts-xacml/src/datatypes.rs|trait DataType",
        "compare",
        "a default: a type with no order.",
    ),
];

/// `file|function`, the slots it reads that may be empty, and why the answer
/// it gives then lets nobody in.
const UNFILLED: &[(&str, &str)] = &[
    (
        "crates/sts-store/src/authority_rows.rs|authority_heard",
        "with no certificate authority's rows held there is no held copy to bring up to date, and the caller adopts the stored one; Stack::unfilled() names the slot where a store keeps keys and nobody holds them",
    ),
    (
        "crates/sts-oauth/src/consent.rs|view",
        "without words in the person's language the page shows the registered description of the scope and the type, and decides nothing by it; Stack::unfilled() names the slot",
    ),
    (
        "crates/sts-credentials/src/credentials.rs|fido_amr",
        "filled as the families are declared, before anything is served; with no register no key is known to be software, and Node answers the same",
    ),
    (
        "crates/sts-credentials/src/credentials.rs|note_enrolled",
        "filled as the families are declared, before anything is served; it records a token beside a passkey that is already written, and decides nothing",
    ),
    (
        "crates/sts-credentials/src/credentials.rs|oath_hardware",
        "with no register no code is evidence of hardware",
    ),
    (
        "bins/sts-runtime/src/crl_directory.rs|known",
        "filled as the hierarchy is opened, before anything is served; without an authority there is no list to publish",
    ),
    (
        "bins/sts-runtime/src/crl_directory.rs|publish_lists",
        "filled as the hierarchy is opened, before anything is served; without an authority there is no list to publish",
    ),
    (
        "crates/sts-http/src/branding.rs|drawn",
        "a page is drawn in the product's own colours, with no logo",
    ),
    (
        "crates/sts-http/src/shell.rs|default_locale_for",
        "a page is in the product's default language",
    ),
    (
        "crates/sts-http/src/surfaces.rs|set_locales",
        "fills the slot; a host made without one keeps the default language",
    ),
    (
        "crates/sts-mail/src/channel.rs|send_after_commit",
        "the row is stored, and the scheduler's mail.deliver sends it, every mail.deliverS (15 seconds); sts-mail's what_nobody_sends_after_the_commit_the_sweep_does sends one so",
    ),
    (
        "crates/sts-mail/src/channel.rs|started",
        "starts what send_after_commit was given, and the same job sends the row where it does not; the warning of an ambiguous transport and a try of one are then left to the next send",
    ),
    (
        "crates/sts-store/src/live_directory.rs|rows",
        "without the lifecycle no realm is being removed, so its rows are shown",
    ),
    (
        "crates/sts-authn-api/src/wiring.rs|tell",
        "a password that was accepted already, told to who derives Kerberos keys from it: without that family nobody has any",
    ),
    (
        "crates/sts-logout/src/wiring.rs|clear_sign_out",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|delete_pre_authorized_code",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|disown",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|dispatch",
        "set as the authorization server is made, before any request; without it a session that ends has nobody to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|find",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|kerberos_realm_of",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|logout_addresses_for",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|logout_targets_for",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|on_expiry",
        "set as the authorization server is made, before any request; without it a session that ends has nobody to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|plan",
        "set as the authorization server is made, before any request; without it a session that ends has nobody to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|pre_authorized_codes",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|realm",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|rows_for_subject",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|sign_ins_awaiting_collection",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|sign_out",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|signed_out_at",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-logout/src/wiring.rs|withdraw_sign_in",
        "every family sets its own as the service starts; a process without that family has nothing of it to end or to tell",
    ),
    (
        "crates/sts-registers/src/applications/mod.rs|sources",
        "each register of the runtime is given its value sources as it is built",
    ),
    (
        "crates/sts-registers/src/cascade.rs|selected_for",
        "the roles a session chose; without the reader it holds none of them, and an application that requires one refuses",
    ),
    (
        "crates/sts-registers/src/roles.rs|selected_roles_of",
        "the roles a session chose; without the reader it holds none of them, and an application that requires one refuses",
    ),
    (
        "crates/sts-oauth/src/ciba.rs|expire",
        "a request that expired ends all the same; without the notices its push client is not told, and no push request is approved without them (answer() refuses)",
    ),
    (
        "crates/sts-tls/src/truststore.rs|also_trusted",
        "asked for a warning's text only; without it an add says nothing of an anchor trusted elsewhere too",
    ),
    (
        "crates/sts-tls/src/truststore.rs|propose",
        "without a store an anchor is this process's until it stops, and the answer says that it is not stored",
    ),
    (
        "crates/sts-tls/src/truststore.rs|reload",
        "without a store there is nothing to read again; the truststore is as it was",
    ),
    (
        "crates/sts-tls/src/truststore.rs|is_kept",
        "says whether there is a store",
    ),
    (
        "bins/sts-runtime/src/account_events.rs|inbox_about",
        "a person is shown no event of their account",
    ),
    (
        "bins/sts-runtime/src/account_events.rs|move_participation",
        "nobody's events are shared, so there is nothing to move",
    ),
    (
        "bins/sts-runtime/src/devices.rs|end_grants",
        "an act that ends something is refused before it, with no families",
    ),
    (
        "bins/sts-runtime/src/devices.rs|end_sessions",
        "as end_grants",
    ),
    (
        "bins/sts-runtime/src/devices.rs|revoke_certificates",
        "as end_grants",
    ),
    (
        "bins/sts-runtime/src/devices.rs|is_administrator",
        "read where an allowed sign-in may arm the requirement, and the gate that allows one is a family's",
    ),
    (
        "bins/sts-runtime/src/devices.rs|is_live",
        "a session is said to have ended, on a page",
    ),
    (
        "bins/sts-runtime/src/devices.rs|security_keys",
        "a person has no passkey to link, so the link is refused",
    ),
    (
        "bins/sts-runtime/src/account_events.rs|credential_compromised",
        "its answer is whether anybody hears, and nobody does",
    ),
    (
        "bins/sts-runtime/src/account_events.rs|heard",
        "whether anybody hears, asked before a signal is made",
    ),
    (
        "bins/sts-runtime/src/listener.rs|staple",
        "a handshake without an OCSP response, which lets nobody in",
    ),
    (
        "bins/sts-runtime/src/listeners.rs|register",
        "the listener staples nothing, as above",
    ),
    (
        "bins/sts-runtime/src/account_events.rs|say",
        "the listener is set as the runtime is built; without one no signal is sent, and nobody is let in",
    ),
    (
        "bins/sts-runtime/src/solo.rs|end_gnap_grants",
        "the register is named as it is made; without one GNAP reads the application as gone and ends its grants",
    ),
    (
        "crates/sts-logout/src/wiring.rs|can_tell_partner",
        "filled with the federation family: without it the answer is that no partner can be told, and why",
    ),
    (
        "crates/sts-logout/src/wiring.rs|partner_logout_for",
        "the same answer; the session here ends all the same",
    ),
    (
        "crates/sts-logout/src/wiring.rs|render_partner_logouts",
        "nothing is drawn for partners that nobody named",
    ),
    (
        "bins/sts-runtime/src/application_documents.rs|sp_metadata",
        "filled with the SAML family: without it a document is not consumed, and the answer says so",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|bootstrap_name",
        "nobody is left out of the administrators' second factor",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|check_passkey",
        "the passkey is refused, and says so in the log",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|console_roles_of",
        "whoever cannot be asked about is taken for an administrator, so the second factor is asked of them",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|device_requirement",
        "a compliant device is required",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|role_application",
        "the name as given; the check of the session refuses it",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|role_box_offered",
        "no box is drawn, and no dynamic role is chosen",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|role_eligible",
        "nobody is eligible for the role",
    ),
    (
        "bins/sts-runtime/src/family_issuance.rs|role_offer",
        "a role is required and none is offered, so no session starts",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/keys.rs|certificate_header",
        "a credential is signed with no certificate named in its header",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/keys.rs|ensure_certificate",
        "the key stays without a certificate until the authority is there",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/keys.rs|trust_of",
        "an authority that has not started has certified no key of this realm, so none is revoked; it is set before a listener binds",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/keys.rs|x5c_of",
        "no chain is published",
    ),
    (
        "bins/sts-runtime/src/key_certification.rs|certify",
        "asked before the authority started: the next ask certifies",
    ),
    (
        "bins/sts-runtime/src/store.rs|restore",
        "a run row is taken as the store has it, and the scheduler reads it when it starts",
    ),
    (
        "bins/sts-runtime/src/trust.rs|anchor_pems",
        "no anchor, so no certificate is trusted by one",
    ),
    (
        "bins/sts-runtime/src/trust.rs|bundle",
        "no bundle, so no SVID verifies",
    ),
    (
        "bins/sts-runtime/src/trust.rs|federated",
        "no foreign trust domain is known",
    ),
    (
        "bins/sts-runtime/src/trust.rs|rows",
        "no authority of this service's own, so no certificate is its own",
    ),
    (
        "bins/sts-runtime/src/trust.rs|trust_anchors",
        "no anchor, so no certificate is trusted by one",
    ),
    (
        "bins/sts-runtime/src/trust.rs|trust_domain",
        "no trust domain, which no SVID is in",
    ),
    (
        "crates/sts-authn/src/sessions.rs|notify",
        "the observer of a session's life: UNTIL FILLED no family is told that a session ended by itself",
    ),
    (
        "crates/sts-core/src/mode.rs|report",
        "a description of the mode, which decides nothing",
    ),
    (
        "crates/sts-core/src/secrets.rs|reconnector",
        "copies what is filled to the store's second reader",
    ),
    (
        "crates/sts-core/src/settings.rs|ambient_realm",
        "before there are realms there is no ambient one",
    ),
    (
        "crates/sts-core/src/settings.rs|management_api_base_url",
        "the process's own base address",
    ),
    (
        "crates/sts-core/src/settings.rs|reset_override",
        "before there are realms the write is the process's, which `default_realm_only_problem` was asked about",
    ),
    (
        "crates/sts-core/src/settings.rs|set_override",
        "the gate's own refusal is added to `check_override`'s, which is always asked; UNTIL FILLED at the start no request can write",
    ),
    (
        "crates/sts-http/src/branding.rs|logo_response",
        "404: there is no logo",
    ),
    (
        "crates/sts-registers/src/applications/mod.rs|fga_hook",
        "UNTIL FILLED an application made or removed changes no fine-grained rule",
    ),
    (
        "crates/sts-registers/src/applications/mod.rs|fga_lifecycle_installed",
        "says that nothing is installed",
    ),
    (
        "crates/sts-registers/src/cascade.rs|unfilled",
        "says which are not filled",
    ),
    (
        "crates/sts-directory/src/shared.rs|lock",
        "no layers is a tree every operation sees alike, as one test's is; the runtime's copies are given theirs as they are made",
    ),
    (
        "crates/sts-store/src/live_directory.rs|view",
        "what holds off the commits is there wherever there are units of work; without it every write is there at once, and nothing is half made",
    ),
    (
        "crates/sts-store/src/minted.rs|note",
        "the row is in the journal, and the timer's flush writes it",
    ),
    (
        "crates/sts-store/src/minted.rs|set_scheduler",
        "fills it",
    ),
    (
        "bins/sts-runtime/src/stack.rs|router",
        "the listener's certificate has no route of its own until the listeners are built",
    ),
    (
        "bins/sts-runtime/src/store.rs|adopt",
        "nobody is told of an origin lost before the cluster's node is made; the store refuses that origin's writes itself",
    ),
    (
        "crates/sts-authn-api/src/door.rs|browser_binding",
        "a consent belongs to no browser where there is no consent screen, and its operations answer that they are not there",
    ),
    (
        "crates/sts-store/src/minted.rs|restore",
        "the rows are in the journal, and the timer's flush writes them",
    ),
    (
        "crates/sts-logout/src/wiring.rs|cleanup_targets_for",
        "filled with the WS-Federation family; without it nobody holds a sign-in to clean up",
    ),
    (
        "bins/sts-runtime/src/family_uma/seam.rs|delete_pct",
        "the family joins as the service starts, and Stack::unfilled() names the slot at the start where it did not",
    ),
    (
        "bins/sts-runtime/src/family_uma/seam.rs|pcts_of",
        "the family joins as the service starts, and Stack::unfilled() names the slot at the start where it did not",
    ),
    (
        "bins/sts-runtime/src/devices.rs|android_registered",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk.rs|ask_for",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk.rs|reevaluate",
        "empty is an error with a code, and what was asked stays owed",
    ),
    (
        "bins/sts-runtime/src/risk/engine.rs|adopt",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk/engine.rs|holds_device",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk/engine.rs|live_sessions",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk/engine.rs|name_of",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "bins/sts-runtime/src/risk/engine.rs|subject_of",
        "filled as the runtime is built; nothing is served before that",
    ),
    (
        "crates/sts-store/src/persistence.rs|apply",
        "no driver means no changes to apply",
    ),
];

/// The implementation, or the trait, a function is written in.
fn owner(f: &SourceFile, at: usize) -> Option<String> {
    let (open, _) = f.enclosing(at).into_iter().next()?;
    let header = f.header(open).split_whitespace().collect::<Vec<_>>();
    let header = header.join(" ");
    let plain = Regex::new(r"<[^<>]*>").unwrap();
    let mut bare = header;
    loop {
        let next = plain.replace_all(&bare, "").to_string();
        if next == bare {
            break;
        }
        bare = next;
    }
    let of = Regex::new(
        r"\bimpl ?(?:[a-z_0-9]+::)*([A-Za-z0-9_]+) for &?(?:[a-z_0-9]+::)*([A-Za-z0-9_]+)",
    )
    .unwrap();
    let is = Regex::new(r"\btrait ([A-Za-z0-9_]+)").unwrap();
    if let Some(c) = of.captures(&bare) {
        return Some(format!("{} for {}", &c[1], &c[2]));
    }
    is.captures(&bare).map(|c| format!("trait {}", &c[1]))
}

/// The arguments a function names, less its receiver; None when it has none.
fn arguments(signature: &str) -> Option<Vec<String>> {
    let open = signature.find('(')?;
    let (mut depth, mut angle) = (0i32, 0i32);
    let mut out = vec![String::new()];
    let mut before = ' ';
    for c in signature[open..].chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '<' => angle += 1,
            '>' if before != '-' => angle -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
        if c == ',' && depth == 1 && angle == 0 {
            out.push(String::new());
        } else if !(c == '(' && depth == 1 && before == ' ') {
            if let Some(last) = out.last_mut() {
                last.push(c);
            }
        }
        before = c;
    }
    let named: Vec<String> = out
        .iter()
        .map(|a| a.trim_start_matches('(').trim())
        .filter(|a| !a.is_empty())
        .map(|a| a.split(':').next().unwrap_or("").trim().to_string())
        .filter(|a| !a.split_whitespace().any(|w| w.ends_with("self")))
        .collect();
    if named.is_empty() {
        None
    } else {
        Some(named)
    }
}

/// Every `file|owner|method` that answers without looking.
fn unasked(f: &SourceFile) -> Vec<String> {
    let word = Regex::new(r"\bself\b").unwrap();
    let refuses = Regex::new(r"^(?:Err|missing|not_ported)\s*\(").unwrap();
    let mut out = Vec::new();
    for g in f.functions() {
        let Some((open, close)) = g.body else {
            continue;
        };
        let Some(owner) = owner(f, g.at) else {
            continue;
        };
        let Some(named) = arguments(&f.code[g.at..open]) else {
            continue;
        };
        if !named.iter().all(|a| a.starts_with('_')) {
            continue;
        }
        let body = f.code[open + 1..close].trim();
        let raw = f.raw.get(open + 1..close).unwrap_or("");
        if word.is_match(body)
            || refuses.is_match(body)
            || raw.contains("\"ok\": false")
        {
            continue;
        }
        out.push(format!("{}|{owner}|{}", f.rel, g.name));
    }
    out
}

#[test]
fn a_port_that_answers_without_looking_is_on_the_list() {
    let read: Vec<SourceFile> = Workspace::here()
        .sources()
        .unwrap()
        .into_iter()
        .filter(|f| is_service_code(&f.rel))
        .filter(|f| !f.rel.starts_with("bins/xacml-pep/"))
        .filter(|f| !f.rel.ends_with("_tests.rs"))
        .collect();
    assert!(read.len() > 50, "the walk found the source files it checks");
    let found: Vec<String> = read.iter().flat_map(unasked).collect();
    let allowed: Vec<String> = UNASKED
        .iter()
        .flat_map(|(at, methods, _)| {
            methods.split_whitespace().map(move |m| format!("{at}|{m}"))
        })
        .collect();
    let (new, stale) = ratchet(found, allowed.iter().map(String::as_str));
    assert!(
        new.is_empty() && stale.is_empty(),
        "a port that answers without reading its question is listed in \
         UNASKED with what it lets through\n  not on the list: {}\n  on the \
         list and gone (delete it): {}",
        listed(&new),
        listed(&stale)
    );
    for (at, _, why) in UNASKED {
        assert!(!why.trim().is_empty(), "{at} says why");
    }
}

/// The guard finds the gate it was written for, and leaves a refusal alone.
#[test]
fn a_gate_that_always_says_yes_is_found() {
    let f = SourceFile::new(
        "crates/x/src/lib.rs".into(),
        "impl ports::Gate for Open<'_> {\n    fn check(&self, _ask: \
         &Map<String, Json>) -> Json {\n        json!({ \"allowed\": true \
         })\n    }\n    fn told(&self, _what: &str) {}\n    fn no(&self, \
         _who: &str) -> Result<(), String> {\n        Err(\"\".into())\n    \
         }\n    fn asks(&self, who: &str) -> bool {\n        \
         who.is_empty()\n    }\n}\ntrait P {\n    fn may(&self, _a: (u8, \
         u8)) -> bool {\n        true\n    }\n}\n"
            .into(),
    );
    assert_eq!(
        unasked(&f),
        [
            "crates/x/src/lib.rs|Gate for Open|check",
            "crates/x/src/lib.rs|Gate for Open|told",
            "crates/x/src/lib.rs|trait P|may",
        ]
    );
}

/// How a file's slots are read: a field or a newtype that holds a port once
/// it is filled.
fn slot_reads(f: &SourceFile) -> Vec<Regex> {
    // One that is given a value when it is made is not empty, and what a
    // lock holds of a concrete type is state and no port.
    let port = concat!(
        r"(?:[\w:]+::)?(?:",
        r"Once(?:Lock|Cell)\s*<\s*(?:[\w:]+::)?(?:Arc|Weak|Box)\b",
        r"|(?:RwLock|Mutex)\s*<\s*(?:Option\s*<\s*(?:[\w:]+::)?",
        r"(?:Arc|Weak|Box)\s*<\s*dyn\b|(?:[\w:]+::)?Weak\b))",
    );
    let field = Regex::new(&format!(r"(\w+)\s*:\s*{port}")).unwrap();
    let newtype = Regex::new(&format!(
        r"struct\s+\w+\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?(?:Arc\s*<\s*)?{port}"
    ))
    .unwrap();
    let mut names: Vec<String> = field
        .captures_iter(&f.code)
        .map(|c| c[1].to_string())
        .collect();
    if newtype.is_match(&f.code) {
        names.push("0".to_string());
    }
    names
        .iter()
        .map(|name| {
            Regex::new(&format!(
                r"\bself\s*\.\s*(?:\w+\s*\.\s*)?{name}\s*\.\s*(?:get|read|lock)\s*\(\s*\)"
            ))
            .unwrap()
        })
        .collect()
}

/// What a function says where the slot read at `at` is empty: the `else` of
/// the statement, or the statement.
fn when_empty(f: &SourceFile, at: usize, end: usize) -> &str {
    let mut depth = 0i32;
    for (i, c) in f.code[at..end].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth <= 0 => {
                let open = at + i;
                let close = f.close_of(open).unwrap_or(end);
                if f.code[at..open].trim_end().ends_with("else") {
                    return &f.code[open..close];
                }
                let after = f.code[close + 1..end].trim_start();
                if !after.starts_with("else") {
                    return &f.code[at..close];
                }
                return after;
            }
            ';' if depth <= 0 => return &f.code[at..at + i],
            _ => {}
        }
    }
    &f.code[at..end]
}

/// Every `file|function` that reads a slot and refuses nothing where it is
/// empty.
fn unfilled(f: &SourceFile) -> Vec<String> {
    let mut reads = slot_reads(f);
    if reads.is_empty() {
        return Vec::new();
    }
    let refuses = Regex::new(
        r"\b(?:Err|Unported|missing|not_ported|ok_or|ok_or_else|refused?\w*|unavailable\w*)\s*\(|_UNAVAILABLE\b",
    )
    .unwrap();
    let functions = f.functions();
    let mut out = Vec::new();
    let mut seen = 0;
    // A function that hands on what it found, or nothing, leaves the answer
    // to whoever calls it.
    while seen < reads.len() {
        let read = reads[seen].clone();
        seen += 1;
        for g in &functions {
            let Some((open, close)) = g.body else {
                continue;
            };
            let signature = &f.code[g.at..open];
            let hands_on = signature.contains("-> Option<");
            for m in read.find_iter(&f.code[open..close]) {
                let key = format!("{}|{}", f.rel, g.name);
                if hands_on {
                    let call = format!(r"\bself\s*\.\s*{}\s*\(\s*\)", g.name);
                    if !reads.iter().any(|r| r.as_str() == call) {
                        reads.push(Regex::new(&call).unwrap());
                    }
                } else if !refuses.is_match(when_empty(
                    f,
                    open + m.start(),
                    close,
                )) && !out.contains(&key)
                {
                    out.push(key);
                }
            }
        }
    }
    out
}

#[test]
fn a_slot_whose_empty_answer_refuses_nobody_is_on_the_list() {
    let read: Vec<SourceFile> = Workspace::here()
        .sources()
        .unwrap()
        .into_iter()
        .filter(|f| is_service_code(&f.rel))
        .filter(|f| !f.rel.starts_with("bins/xacml-pep/"))
        .filter(|f| !f.rel.ends_with("_tests.rs"))
        .collect();
    let found: Vec<String> = read.iter().flat_map(unfilled).collect();
    let (new, stale) = ratchet(found, UNFILLED.iter().map(|(at, _)| *at));
    assert!(
        new.is_empty() && stale.is_empty(),
        "a function that answers for a slot nobody filled is listed in \
         UNFILLED with why that lets nobody in\n  not on the list: {}\n  on \
         the list and gone (delete it): {}",
        listed(&new),
        listed(&stale)
    );
    for (at, why) in UNFILLED {
        assert!(!why.trim().is_empty(), "{at} says why");
    }
}

/// The guard finds an empty slot that says yes, through a helper too, and
/// leaves one that refuses alone.
#[test]
fn an_empty_slot_that_says_yes_is_found() {
    let f = SourceFile::new(
        "crates/x/src/lib.rs".into(),
        "struct Slot(OnceLock<Weak<Shared>>);\nimpl Slot {\n    fn \
         asked(&self) -> Option<Arc<Shared>> {\n        \
         self.0.get().and_then(Weak::upgrade)\n    }\n    fn may(&self) -> \
         bool {\n        self.asked().map_or(true, |s| s.may())\n    }\n    \
         fn told(&self) {\n        if let Some(s) = self.0.get() {\n            \
         s.told();\n        }\n    }\n    fn check(&self) -> \
         Result<(), String> {\n        let Some(s) = self.asked() else {\n            \
         return Err(String::new());\n        };\n        s.check()\n    }\n    \
         fn open(&self) -> bool {\n        let Some(s) = self.0.get() else \
         {\n            return true;\n        };\n        s.open()\n    }\n}\n"
            .into(),
    );
    assert_eq!(
        unfilled(&f),
        [
            "crates/x/src/lib.rs|told",
            "crates/x/src/lib.rs|open",
            "crates/x/src/lib.rs|may",
        ]
    );
}
