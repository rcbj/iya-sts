// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which handler answers each operation of the model: an EXHAUSTIVE match
//! over [`Operation`], whose last arm is the list of operations not yet
//! ported (`not_yet_ported.rs`). So the build itself holds the rule Node's
//! route table holds by construction: every operation the model has is
//! routed or named as not yet ported, and nothing is routed that the model
//! does not have (a handler can only be bound to an `Operation`).

use crate::operations::Operation;

/// The handlers this crate has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    Index,
    OpenApi,
    ConsoleOperations,
    ConsoleOpenApi,
    Config,
    ConfigAction,
    TlsConnection,
    Mode,
    Realms,
    RealmsAction,
    Status,
    /// `GET /admin-api/applications` (the list; the drill-down is not yet
    /// ported).
    Applications,
    /// `POST /admin-api/applications/{action}`, the register's own acts.
    ApplicationsAction,
    /// `GET /admin-api/me` (`console.rs`).
    Me,
    /// `GET /admin-api/console`, the console's frame.
    ConsoleShell,
    /// `GET /admin-api/console/dashboard`, the console twin of the status.
    ConsoleDashboard,
    /// `GET /admin-api/announcements`.
    Announcements,
    /// `POST /admin-api/users/{action}`: `create`, `disable` and `enable`,
    /// through `sts-registers`' `People` (the lock written by
    /// `sts-credentials`, a disable ending what the person holds through
    /// the runtime's sign-out).
    UsersAction,
    /// `POST /admin-api/groups/{action}`: `create` and `add-member`,
    /// through `sts-registers`' `People::groups()` and the directory's
    /// group writer.
    GroupsAction,
    /// A read the runtime answers over its registers (`SetupPorts::view`):
    /// `GET /admin-api/groups` and the views ported after it.
    View,
    /// A read that waits for the store (`SetupPorts::later`).
    Later,
    /// A family's own act or view (`families.rs`): the certificate
    /// authority's and the enrollment protocols', with their monitors.
    Family,
    /// `POST /admin-api/transactions` and its four actions, answered by the
    /// transaction registry before anything else acts
    /// (`transactions.rs`).
    Transactions,
}

include!("not_yet_ported.rs");

/// The handler of an operation, or `None` while it is not ported.
#[tracing::instrument(level = "debug")]
pub fn handler_of(operation: Operation) -> Option<Handler> {
    match operation {
        Operation::GetIndex => Some(Handler::Index),
        Operation::GetOpenApi => Some(Handler::OpenApi),
        Operation::GetConsoleOperations => Some(Handler::ConsoleOperations),
        Operation::GetConsoleOpenApi => Some(Handler::ConsoleOpenApi),
        Operation::GetConfig => Some(Handler::Config),
        Operation::SetSetting
        | Operation::SetSettings
        | Operation::ResetSetting
        | Operation::ResetAllSettings => Some(Handler::ConfigAction),
        Operation::GetMode => Some(Handler::Mode),
        Operation::GetRealms => Some(Handler::Realms),
        Operation::CreateRealm
        | Operation::UpdateRealm
        | Operation::SetRealmSetting
        | Operation::UnsetRealmSetting
        | Operation::RemoveRealm => Some(Handler::RealmsAction),
        Operation::GetStatus => Some(Handler::Status),
        Operation::GetApplications => Some(Handler::Applications),
        Operation::CreateApplication
        | Operation::ImportApplicationLdif
        | Operation::ExportApplicationLdif
        | Operation::SetApplicationAttribute
        | Operation::AddApplicationValue
        | Operation::RemoveApplicationValue
        | Operation::UpdateApplicationFields
        | Operation::ConfirmApplicationReturnAddress
        | Operation::DiscardApplicationReturnAddress
        | Operation::AddApplicationOwner
        | Operation::RemoveApplicationOwner
        | Operation::RegenerateApplicationClientSecret
        | Operation::RotateApplicationClientSecret
        | Operation::AddApplicationClientSecret
        | Operation::RemoveApplicationClientSecret
        | Operation::RevealApplicationSecret
        | Operation::DeleteApplication
        | Operation::SetApplicationCustomClaim
        | Operation::RemoveApplicationCustomClaim
        | Operation::SetApplicationClaimAttributes
        | Operation::SetApplicationClaimSelections
        | Operation::InheritApplicationClaimAttributes
        | Operation::SetApplicationPermissionClaims
        | Operation::ClearApplicationPermissionClaims
        | Operation::SetApplicationAccessType
        | Operation::RemoveApplicationAccessType
        | Operation::SetApplicationAccessTypeRow
        | Operation::RemoveApplicationAccessTypeRow
        | Operation::SetApplicationAccessTypeNotForPolicy => {
            Some(Handler::ApplicationsAction)
        }
        Operation::GetMe => Some(Handler::Me),
        Operation::GetConsoleShell => Some(Handler::ConsoleShell),
        Operation::GetConsoleDashboard => Some(Handler::ConsoleDashboard),
        Operation::GetConsoleAnnouncements => Some(Handler::Announcements),
        Operation::CreateUser
        | Operation::DeleteUser
        | Operation::ImportUserLdif
        | Operation::ExportUserLdif
        | Operation::SetUserLocalizedClaims
        | Operation::SetUserAudSub
        | Operation::DisableUserAccount
        | Operation::EnableUserAccount
        | Operation::SetUserPassword
        | Operation::ResetUserPassword
        | Operation::DisableUserPasskeys
        | Operation::DisableUserSecondFactors
        | Operation::RequireUserSecondFactor
        | Operation::StopRequiringUserSecondFactor
        | Operation::CreateUserAppPassword
        | Operation::RevokeUserAppPassword
        | Operation::IssuePasswordResetLink
        | Operation::IssueActivationLink
        | Operation::SetUserServiceAccount
        | Operation::AddServiceAccountOwner
        | Operation::RemoveServiceAccountOwner
        | Operation::SetServiceAccountDestination
        | Operation::SetUserAttribute
        | Operation::AddUserAttributeValue
        | Operation::RemoveUserAttributeValue
        | Operation::UpdateUserFields
        | Operation::ClearUserAuthenticatorApp
        | Operation::ClearUserBackupCodes
        | Operation::ClearUserSecurityKey
        | Operation::RenameUserPasskey
        | Operation::ClearUserHotpToken
        | Operation::ClearUserYubiOtp
        | Operation::ClearHotpToken
        | Operation::ClearEmailFactor
        | Operation::ClearUserEmailFactor
        | Operation::SetUserMail
        | Operation::ClearYubiOtp
        | Operation::ClearAuthenticatorApp
        | Operation::ClearSecurityKey
        | Operation::SetUserPseudonyms => Some(Handler::UsersAction),
        Operation::GetGroups
        | Operation::GetUsers
        | Operation::GetMultiFactor
        | Operation::GetWorkerPools
        | Operation::GetNodeHealth
        | Operation::GetErrorCodes
        | Operation::GetScheduler
        | Operation::RunSchedulerJob
        | Operation::StepDownScheduler
        | Operation::CollectGarbage
        | Operation::GrantGlobalConsent
        | Operation::GetConsent
        | Operation::RevokeGlobalConsent
        | Operation::RevokeConsent
        | Operation::RevokeApplicationConsent
        | Operation::ForgetUserConsent
        | Operation::GrantAdminRole
        | Operation::GetAdminRoles
        | Operation::GetNewUserForm
        | Operation::GetIssued
        | Operation::GetTokenLifetimes
        | Operation::SetTokenLifetimes
        | Operation::ResetTokenLifetimes
        | Operation::GetIssuedSet
        | Operation::RevokeToken
        | Operation::RestoreToken
        | Operation::RevokeIssuedArtifact
        | Operation::RestoreIssuedArtifact
        | Operation::RevokeIssuedSet
        | Operation::RestoreIssuedSet
        | Operation::RevokeTokensByKind
        | Operation::RevokeTokensBySubject
        | Operation::RevokeTokensByUser
        | Operation::RevokeAllTokens
        | Operation::GetTlsSettings
        | Operation::GetWsFedSettings
        | Operation::GetWsTrustSettings
        | Operation::GetClusterSettings
        | Operation::GetPersistenceSettings
        | Operation::GetLdapSettings
        | Operation::GetWebauthnSettings
        | Operation::GetBackupCodesSettings
        | Operation::GetDirectoryApplications
        | Operation::GetDirectoryRoles
        | Operation::GetDirectoryPolicies
        | Operation::GetPivSettings
        | Operation::GetYubiOtpSettings
        | Operation::GetSshUserCaSettings
        | Operation::ExportPasskeyAttestationEvidence
        | Operation::GetOpenPgpSettings
        | Operation::GetTotpSettings
        | Operation::GetHardwareTokensSettings
        | Operation::GetOathTokensSettings
        | Operation::GetOid4vpSettings
        | Operation::GetOid4vciSettings
        | Operation::GetOauth2Settings
        | Operation::RevokePermission
        | Operation::GrantPermission
        | Operation::RemovePermission
        | Operation::DefinePermission
        | Operation::SetPermissionBase
        | Operation::RemoveRoleOwner
        | Operation::AddRoleOwner
        | Operation::RemoveRoleConferringClient
        | Operation::AddRoleConferringClient
        | Operation::RemoveRolePermission
        | Operation::AddRolePermission
        | Operation::RemoveRoleMember
        | Operation::AddRoleMember
        | Operation::DescribeRole
        | Operation::DeleteRole
        | Operation::CreateRole
        | Operation::RevokeAdminRole
        | Operation::GetDirectoryEntries
        | Operation::GetDirectoryDevices
        | Operation::GetDirectoryService
        | Operation::GetAudit
        | Operation::GetSessions
        | Operation::RevokeSession
        | Operation::EndAllSessions
        | Operation::GetLiveSessions
        | Operation::GlobalLogout
        | Operation::EndLiveSessions
        | Operation::RetryBackchannelDelivery
        | Operation::RestoreLoggedOutToken
        | Operation::ClearKerberosSignOut
        | Operation::GetRoles
        | Operation::PreviewRoleIssuance
        | Operation::GetOwnership
        | Operation::GetServiceAccounts
        | Operation::GetUserAppPasswords
        | Operation::SetOwnerProtected
        | Operation::GetNewRoleForm
        | Operation::DeletePushedRequest
        | Operation::GetPortalPages
        | Operation::GetPermissionGroups
        | Operation::GetPermissions
        | Operation::GetNewGroupForm
        | Operation::GetNewPolicyForm
        | Operation::SetRoleMembershipMode
        | Operation::SetRoleSelection
        | Operation::SetRoleEligibilityPolicy
        | Operation::TestRoleEligibility
        | Operation::GetNewApplicationForm
        | Operation::GetConsoleNewApplicationForm
        | Operation::GetAuditIntegrity
        | Operation::GetClaims
        | Operation::AddClaim
        | Operation::AddAttributeClaim
        | Operation::RemoveClaim
        | Operation::ClearClaims
        | Operation::ReplaceClaims
        | Operation::SetClaimAttributes
        | Operation::SelectAllClaimAttributes
        | Operation::ClearClaimAttributes
        | Operation::GetSamlAssertions
        | Operation::SetSamlAssertions
        | Operation::ResetSamlAssertions
        | Operation::GetKerberosPacClaims
        | Operation::AddKerberosPacClaim
        | Operation::AddKerberosPacAttributeClaim
        | Operation::RemoveKerberosPacClaim
        | Operation::ClearKerberosPacClaims
        | Operation::ReplaceKerberosPacClaims
        | Operation::SetKerberosPacClaimAttributes
        | Operation::SelectAllKerberosPacClaimAttributes
        | Operation::ClearKerberosPacClaimAttributes
        | Operation::GetSamlAttributes
        | Operation::AddSamlAttribute
        | Operation::AddSamlDirectoryAttributeClaim
        | Operation::RemoveSamlAttribute
        | Operation::ClearSamlAttributes
        | Operation::ReplaceSamlAttributes
        | Operation::SetSamlDirectoryAttributes
        | Operation::SelectAllSamlDirectoryAttributes
        | Operation::ClearSamlDirectoryAttributes
        | Operation::GetUserInfoClaims
        | Operation::AddUserInfoClaim
        | Operation::AddUserInfoAttributeClaim
        | Operation::RemoveUserInfoClaim
        | Operation::ClearUserInfoClaims
        | Operation::ReplaceUserInfoClaims
        | Operation::SetUserInfoClaimAttributes
        | Operation::SelectAllUserInfoClaimAttributes
        | Operation::ClearUserInfoClaimAttributes
        | Operation::SavePasswordPolicy
        | Operation::ResetPasswordPolicy
        | Operation::SaveAuthnPolicy
        | Operation::ResetAuthnPolicy
        | Operation::SaveNamedAuthnPolicy
        | Operation::DeleteNamedAuthnPolicy
        | Operation::SaveServiceAccountPolicy
        | Operation::ResetServiceAccountPolicy
        | Operation::SavePasskeyPolicy
        | Operation::ResetPasskeyPolicy
        | Operation::SaveLocalePolicy
        | Operation::ResetLocalePolicy
        | Operation::SaveAttributesPolicy
        | Operation::ResetAttributesPolicy
        | Operation::DefinePersonAttribute
        | Operation::UpdatePersonAttribute
        | Operation::RemovePersonAttribute
        | Operation::SavePostLoginPolicy
        | Operation::ResetPostLoginPolicy
        | Operation::GetPolicies
        | Operation::GetTlsKeyExchange
        | Operation::GetMail
        | Operation::SendMailTestMessage
        | Operation::SendMailVerificationLink
        | Operation::SaveMailTemplate
        | Operation::ResetMailTemplate
        | Operation::GetMailOutbox
        | Operation::RetryMailDeadLetter
        | Operation::GetMalwareScanning
        | Operation::GetAccountReview
        | Operation::RemoveBrandingLogo
        | Operation::SaveBranding
        | Operation::GetBranding
        | Operation::GetApiExplorer
        | Operation::GetAccountApi
        | Operation::GetConfigDump
        | Operation::GetXacml
        | Operation::GetXacmlAuthzen
        | Operation::SetAuthzenAttribute
        | Operation::RemoveAuthzenAttribute
        | Operation::SetAuthzenScope
        | Operation::SetAuthzenCallbacks
        | Operation::EnableApplicationFga
        | Operation::DisableApplicationFga
        | Operation::CreateApplicationFgaPolicy
        | Operation::ResetApplicationFgaPolicy
        | Operation::GetXacmlPolicies
        | Operation::GetXacmlEditor
        | Operation::GetXacmlDecision
        | Operation::GetXacmlMonitor
        | Operation::GetDirectoryPeps
        | Operation::GetXacmlPeps
        | Operation::DisableXacmlPep
        | Operation::EnableXacmlPep
        | Operation::ForgetXacmlPep
        | Operation::IssueXacmlPepCertificate
        | Operation::ReportPepDecisions
        | Operation::GetXacmlPepClusters
        | Operation::SyncXacmlPep
        | Operation::IssueXacmlPepCredential
        | Operation::SetXacmlPepProxy
        | Operation::ClearXacmlPepProxy
        | Operation::SetXacmlPepRouteIdentity
        | Operation::SetXacmlPepSettings
        | Operation::ClearXacmlPepSettings
        | Operation::SetXacmlPepApplication
        | Operation::ClearXacmlPepApplication
        | Operation::SetXacmlPepListener
        | Operation::SetXacmlPepEnvironmentTuning
        | Operation::RemoveXacmlPepListener
        | Operation::RenewXacmlPepListenerCertificate
        | Operation::SetXacmlPepRoute
        | Operation::RemoveXacmlPepRoute
        | Operation::SetXacmlPepRouteApplication
        | Operation::SetXacmlPepRouteAuthorization
        | Operation::GenerateXacmlPepRoutePolicy
        | Operation::CreateXacmlPepCluster
        | Operation::DeleteXacmlPepCluster
        | Operation::AddXacmlPepClusterMember
        | Operation::RemoveXacmlPepClusterMember
        | Operation::SetXacmlPepClusterMember
        | Operation::SetXacmlPepClusterProxy
        | Operation::SetXacmlPepClusterSettings
        | Operation::SetXacmlPepClusterRoute
        | Operation::RemoveXacmlPepClusterRoute
        | Operation::GenerateXacmlPepClusterRoutePolicy
        | Operation::SetXacmlPepClusterListener
        | Operation::RemoveXacmlPepClusterListener
        | Operation::CreateXacmlPolicy
        | Operation::ImportXacmlAlfa
        | Operation::EnableXacmlPolicy
        | Operation::DisableXacmlPolicy
        | Operation::SetXacmlRootPolicy
        | Operation::DeleteXacmlPolicy
        | Operation::EditXacmlPolicy
        | Operation::AddXacmlRule
        | Operation::EditXacmlMatch
        | Operation::RemoveXacmlNode
        | Operation::AddXacmlTargetClause
        | Operation::AddXacmlAlternative
        | Operation::AddXacmlMatch
        | Operation::EditXacmlRule
        | Operation::AddXacmlCondition
        | Operation::SetXacmlApply
        | Operation::SetXacmlValue
        | Operation::SetXacmlDesignator
        | Operation::SetXacmlVariable
        | Operation::AddXacmlArgument
        | Operation::EditXacmlApply
        | Operation::EditXacmlValue
        | Operation::EditXacmlDesignator
        | Operation::AddXacmlRuleObligation
        | Operation::AddXacmlPolicyObligation
        | Operation::AddXacmlRuleAdvice
        | Operation::AddXacmlPolicyAdvice
        | Operation::EditXacmlObligation
        | Operation::AddXacmlAssignment
        | Operation::AddXacmlPolicyToSet
        | Operation::AddXacmlPolicySetToSet
        | Operation::AddXacmlPolicyReference
        | Operation::AddXacmlPolicySetReference
        | Operation::EditXacmlReference
        | Operation::AddXacmlVariable
        | Operation::RenameXacmlVariable
        | Operation::SetXacmlExpressionSelector
        | Operation::EditXacmlSelector
        | Operation::SetXacmlExpressionFunction
        | Operation::EditXacmlFunctionReference
        | Operation::EditXacmlAssignment => Some(Handler::View),
        Operation::GetUsedAssertions
        | Operation::GetMdocIaca
        | Operation::TestMalwareScanning
        | Operation::UploadBrandingLogo => Some(Handler::Later),
        Operation::GetTlsConnection => Some(Handler::TlsConnection),
        Operation::CreateGroup
        | Operation::AddGroupMember
        | Operation::SetGroupMail
        | Operation::SetGroupPolicy
        | Operation::AddGroupOwner
        | Operation::RemoveGroupOwner => Some(Handler::GroupsAction),
        Operation::BuildPkiChain
        | Operation::BuildPkiScope
        | Operation::ReissuePkiUseCase
        | Operation::RecertifyPkiUseCase
        | Operation::ImportPkiCa
        | Operation::BuildPkiRoot
        | Operation::ClearPkiChain
        | Operation::IssuePkiKeyPair
        | Operation::RevokePkiKeyPair
        | Operation::IssuePkiCertificate
        | Operation::RemovePkiObject
        | Operation::ClearPkiObjects
        | Operation::ApplyPkiProfile
        | Operation::GeneratePkiKeyPair
        | Operation::GeneratePkiAltKeyPair
        | Operation::UsePkiStoredKey
        | Operation::ExportPkiKeyPair
        | Operation::UploadPkiCertificate
        | Operation::GetCertificates
        | Operation::InspectCertificates
        | Operation::GetPkiTrust
        | Operation::AddSignerTrustAnchors
        | Operation::RemoveSignerTrustAnchor
        | Operation::RecheckPinnedCertificates
        | Operation::SetParanoidPkiRow
        | Operation::GetTruststore
        | Operation::AddTrustAnchors
        | Operation::RemoveTrustAnchor
        | Operation::GetTruststores
        | Operation::ShowTruststore
        | Operation::CreateTruststore
        | Operation::DeleteTruststore
        | Operation::AddTruststoreCertificates
        | Operation::RemoveTruststoreCertificate
        | Operation::AssignTruststores
        | Operation::UnassignTruststores
        | Operation::SetTruststoreKeys
        | Operation::IssueUserSigningCertificate
        | Operation::RevokeUserSigningCertificate
        | Operation::IssueApplicationSigningCertificate
        | Operation::AnswerUserCibaRequest
        | Operation::BeginUserPasskeyEnrolment
        | Operation::FinishUserPasskeyEnrolment
        | Operation::ImportUserU2fKey
        | Operation::IssueApplicationSoftwareStatement
        | Operation::RevokeApplicationRegistration
        | Operation::RevokeApplicationSigningCertificate
        | Operation::GetUserCertificates
        | Operation::AddUserCertificate
        | Operation::RemoveUserCertificate
        | Operation::AddApplicationCertificate
        | Operation::RemoveApplicationCertificate
        | Operation::IssueUserTlsClientCertificate
        | Operation::RevokeUserTlsClientCertificate
        | Operation::IssueApplicationTlsClientCertificate
        | Operation::RevokeApplicationTlsClientCertificate
        | Operation::RevokePkiCertificate
        | Operation::ReleasePkiCertificateHold
        | Operation::CreateAcmeEab
        | Operation::DeleteAcmeEab
        | Operation::RevokeAcmeCertificate
        | Operation::AddAcmeHostName
        | Operation::RemoveAcmeHostName
        | Operation::RevokeEstCertificate
        | Operation::AddEstHostName
        | Operation::RemoveEstHostName
        | Operation::CreateScepChallenge
        | Operation::DeleteScepChallenge
        | Operation::RevokeScepCertificate
        | Operation::AddScepHostName
        | Operation::RemoveScepHostName
        | Operation::DeactivateAcmeAccount
        | Operation::IssueEstServerKey
        | Operation::ReissueScepRa
        | Operation::GetPki
        | Operation::EnrolPivCertificate
        | Operation::RecoverEscrowedPivKey
        | Operation::GetEscrowedPivKeys
        | Operation::GetOutboundDeliveries
        | Operation::RetryOutboundDelivery
        | Operation::GetAcme
        | Operation::GetAcmeMonitor
        | Operation::GetEst
        | Operation::GetEstMonitor
        | Operation::GetScep
        | Operation::GetScepMonitor
        | Operation::GetScim
        | Operation::GetScimMonitor
        | Operation::GetGnap
        | Operation::GetHardwareTokens
        | Operation::ReportHardwareTokenLost
        | Operation::GetOathTokens
        | Operation::GetYubiOtpTokens
        | Operation::ImportYubiOtpCsv
        | Operation::AssignYubiOtp
        | Operation::RemoveYubiOtp
        | Operation::AddYkvalClient
        | Operation::RemoveYkvalClient
        | Operation::ImportPskcSeedFile
        | Operation::AssignOathToken
        | Operation::RemoveOathToken
        | Operation::GetGnapMonitor
        | Operation::RevokeGnapGrant
        | Operation::DeleteGnapResourceSet
        | Operation::GetUma
        | Operation::GetUmaMonitor
        | Operation::EnableUmaResourceServer
        | Operation::DisableUmaResourceServer
        | Operation::SetUmaOwnsResources
        | Operation::DeleteUmaResource
        | Operation::RevokeUmaRpt
        | Operation::ShareUmaResource
        | Operation::UnshareUmaResource
        | Operation::ApproveUmaRequest
        | Operation::RefuseUmaRequest
        | Operation::GetVerifierRequest
        | Operation::SelectRequestedClaims
        | Operation::AddRequestedClaim
        | Operation::RemoveRequestedClaim
        | Operation::ResetRequestedClaims
        | Operation::SetRequestFormat
        | Operation::StartVerification
        | Operation::GetVerifications
        | Operation::GetLastCredentialRequest
        | Operation::GetCredentialNotification
        | Operation::GetOidfed
        | Operation::AddOidfedSubordinate
        | Operation::RemoveOidfedSubordinate
        | Operation::SuspendOidfedSubordinate
        | Operation::ReinstateOidfedSubordinate
        | Operation::CrawlOidfedCollection
        | Operation::AddOidfedTrustAnchor
        | Operation::RemoveOidfedTrustAnchor
        | Operation::AddOidfedMarkType
        | Operation::RemoveOidfedMarkType
        | Operation::SetOidfedMarkPolicy
        | Operation::RemoveOidfedMarkPolicy
        | Operation::IssueOidfedTrustMark
        | Operation::RevokeOidfedTrustMark
        | Operation::AddOidfedHeldMark
        | Operation::RemoveOidfedHeldMark
        | Operation::ResolveOidfedEntity
        | Operation::RotateOidfedKey
        | Operation::RevokeOidfedKey
        | Operation::GetSsf
        | Operation::GetSsfDeadLetters
        | Operation::SetSsfStreamStatus
        | Operation::TransmitSsfEvent
        | Operation::DeleteSsfStream
        | Operation::ReviveSsfStream
        | Operation::VerifySsfStream
        | Operation::ClearSsfDeadLetters
        | Operation::GetCaep
        | Operation::GetCaepSessions
        | Operation::EmitCaepEvent
        | Operation::ResetCaepSession
        | Operation::ClearCaepSessions
        | Operation::GetRisc
        | Operation::GetRiscAccounts
        | Operation::EmitRiscEvent
        | Operation::ResetRiscAccount
        | Operation::ClearRiscAccounts
        | Operation::GetSignals
        | Operation::ClearSignalsInbox
        | Operation::GetSpiffe
        | Operation::RotateSpiffeAuthority
        | Operation::SetSpiffeFederatedBundle
        | Operation::RemoveSpiffeFederatedBundle
        | Operation::GetSpiffeEntries
        | Operation::CreateSpiffeEntry
        | Operation::UpdateSpiffeEntry
        | Operation::DeleteSpiffeEntry
        | Operation::GetSpiffeBrokers
        | Operation::SetSpiffeBroker
        | Operation::RemoveSpiffeBroker
        | Operation::GetAuthorizationServers
        | Operation::CreateAuthorizationServer
        | Operation::SetAuthorizationServerMember
        | Operation::RemoveAuthorizationServerMember
        | Operation::ResetAuthorizationServerMember
        | Operation::DeleteAuthorizationServer
        | Operation::GetSpiffeAgents
        | Operation::BanSpiffeAgent
        | Operation::UnbanSpiffeAgent
        | Operation::DeleteSpiffeAgent
        | Operation::CreateSpiffeJoinToken
        | Operation::GetFederationRelationships
        | Operation::GetFederationMap
        | Operation::LinkUserFederation
        | Operation::UnlinkUserFederation
        | Operation::CreateFederationRelationship
        | Operation::SetFederationField
        | Operation::AddFederationValue
        | Operation::RemoveFederationValue
        | Operation::EnableFederationRelationship
        | Operation::DisableFederationRelationship
        | Operation::CheckFederationPartner
        | Operation::RegisterAtFederationPartner
        | Operation::RotateFederationKey
        | Operation::DeleteFederationRelationship
        | Operation::DiscoverFederationSignals
        | Operation::CreateFederationSignalsStream
        | Operation::ReadFederationSignalsStream
        | Operation::UpdateFederationSignalsStream
        | Operation::ReplaceFederationSignalsStream
        | Operation::DeleteFederationSignalsStream
        | Operation::ReadFederationSignalsStatus
        | Operation::VerifyFederationSignalsStream
        | Operation::PollFederationSignals
        | Operation::SetFederationSignalsStatus
        | Operation::AddFederationSignalsSubject
        | Operation::RemoveFederationSignalsSubject
        | Operation::UnblockFederationSignals
        | Operation::GetPartnerSignals
        | Operation::GetSaml11RelyingParties
        | Operation::RegisterSaml11RelyingParty
        | Operation::GetSaml2ServiceProviders
        | Operation::UploadWsFedMetadata
        | Operation::RegisterSaml2ServiceProvider
        | Operation::AddSaml2LogoutService
        | Operation::RemoveSaml2LogoutService
        | Operation::SetSaml2SigningCertificate
        | Operation::RemoveSaml2SigningCertificate
        | Operation::ConfirmSaml2SigningCertificate
        | Operation::DiscardSaml2SigningCertificate
        | Operation::SetSaml2MetadataSigningCertificate
        | Operation::RefreshSaml2Metadata
        | Operation::ImportSaml2MetadataFromMdq
        | Operation::UploadSaml2Metadata
        | Operation::IssueApplicationWsTrustDecryptionKey
        | Operation::UploadApplicationWsTrustDecryptionKey
        | Operation::RemoveApplicationWsTrustDecryptionKey
        | Operation::GetSamlIdpInitiatedApplications
        | Operation::SetUserNotDelegated
        | Operation::SetUserMayAct
        | Operation::SetUserDelegationSemantics
        | Operation::GetDelegation
        | Operation::GetDelegationUser
        | Operation::GetDelegationApplication
        | Operation::GetDelegationPolicy
        | Operation::GetDelegationMap
        | Operation::GetDelegationCluster
        | Operation::GetDelegationAllowed
        | Operation::GetDelegationSettings
        | Operation::GetDelegationChain
        | Operation::GetCredentialLineage
        | Operation::GetConsoleDelegationUser
        | Operation::GetConsoleDelegationApplication
        | Operation::GetCredentialStatus
        | Operation::SuspendCredential
        | Operation::ReinstateCredential
        | Operation::RevokeCredential
        | Operation::PublishStatusList
        | Operation::GetCredentialClaims
        | Operation::SelectCredentialClaims
        | Operation::AddCredentialClaim
        | Operation::RemoveCredentialClaim
        | Operation::ResetCredentialClaims
        | Operation::GetKerberosSettings
        | Operation::GetKerberosPrincipals
        | Operation::CreateKerberosServicePrincipal
        | Operation::RotateKerberosServicePrincipal
        | Operation::DeleteKerberosServicePrincipal
        | Operation::ClearKerberosPersonKeys
        | Operation::DropKerberosServicePreviousKeys
        | Operation::DropKerberosPersonPreviousKeys
        | Operation::ResetKerberosPersonKeytab
        | Operation::RotateKerberosKrbtgt
        | Operation::RotateKerberosKrbtgtInvalidate
        | Operation::GetKerberosTrusts
        | Operation::AddKerberosTrust
        | Operation::UpdateKerberosTrust
        | Operation::EnableKerberosTrust
        | Operation::DisableKerberosTrust
        | Operation::RotateKerberosTrustKey
        | Operation::RemoveKerberosTrust
        | Operation::PairKerberosTrust
        | Operation::GetConditionalAccess
        | Operation::SaveConditionalAccess
        | Operation::RemoveConditionalAccess
        | Operation::ImportConditionalAccess
        | Operation::ExportConditionalAccess
        | Operation::SimulateConditionalAccess
        | Operation::HistoryConditionalAccess
        | Operation::ClearConditionalAccess
        | Operation::PopulateDirectory
        | Operation::GetDevices
        | Operation::CreateDevice
        | Operation::UpdateDevice
        | Operation::RemoveDevice
        | Operation::AddDeviceKey
        | Operation::RemoveDeviceKey
        | Operation::SetDeviceCompliance
        | Operation::SetDeviceStatus
        | Operation::ReportDeviceCompliance
        | Operation::GetDevicesMonitor
        | Operation::GetDeviceRegistration
        | Operation::GetUserDevices
        | Operation::RemoveUserDevice
        | Operation::GetUserVerifications
        | Operation::RecordUserVerification
        | Operation::RemoveUserVerification
        | Operation::GetUserSelfIssuedSubjects
        | Operation::GetUserPublishedDids
        | Operation::EnrolUserSelfIssuedSubject
        | Operation::RemoveUserSelfIssuedSubject
        | Operation::SetUserPreferredSelfIssuedSubject
        | Operation::DeactivateUserPublishedDid
        | Operation::GetAttributeSources
        | Operation::AddAttributeSource
        | Operation::UpdateAttributeSource
        | Operation::RemoveAttributeSource
        | Operation::TestAttributeSource
        | Operation::RefreshAttributeSource
        | Operation::RefreshAttributeSourcePerson
        | Operation::GetNewAttributeSourceForm
        | Operation::GetNewDeviceForm
        | Operation::GetPasskeyReport
        | Operation::ExportPasskeyReport
        | Operation::ExportPasskeyAttestationEvidence
        | Operation::RecountPasskeyReport
        | Operation::GetRisk
        | Operation::GetRiskMetrics
        | Operation::UploadRiskDataset
        | Operation::ImportRiskDataset
        | Operation::ActivateRiskDataset
        | Operation::ReloadRiskDatasetVersion
        | Operation::RollbackRiskDataset
        | Operation::AcceptRiskProviderTerms
        | Operation::DeleteRiskDatasetVersion
        | Operation::ApproveAuthzenAccessRequest
        | Operation::DenyAuthzenAccessRequest
        | Operation::RevokeAuthzenAccessRequest
        | Operation::CancelAuthzenAccessRequest => Some(Handler::Family),
        Operation::PostAdminTransactions
        | Operation::PostAdminTransactionsStatus
        | Operation::PostAdminTransactionsRevoke
        | Operation::PostAdminTransactionsProbe
        | Operation::PostAdminTransactionsProbeNavigation => {
            Some(Handler::Transactions)
        }
        not_yet_ported!() => None,
    }
}

/// The handler a `:action` route's unknown action reaches: the one its
/// family's actions are answered by, which refuses it in its own words.
#[tracing::instrument(level = "debug")]
pub fn handler_of_route(route: &str) -> Option<Handler> {
    match route {
        "/admin-api/config/:action" => Some(Handler::ConfigAction),
        "/admin-api/realms/:action" => Some(Handler::RealmsAction),
        "/admin-api/applications/:action" => Some(Handler::ApplicationsAction),
        "/admin-api/users/:action" => Some(Handler::UsersAction),
        "/admin-api/groups/:action" => Some(Handler::GroupsAction),
        "/admin-api/transactions/:action" => Some(Handler::Transactions),
        "/admin-api/roles/:action"
        | "/admin-api/permissions/:action"
        | "/admin-api/ownership/:action"
        | "/admin-api/claims/:action"
        | "/admin-api/policies/:action"
        | "/admin-api/sessions/:action"
        | "/admin-api/tokens/:action"
        | "/admin-api/token-lifetimes/:action"
        | "/admin-api/logout/:action"
        | "/admin-api/mail/:action"
        | "/admin-api/consent/:action"
        | "/admin-api/saml-attributes/:action"
        | "/admin-api/kerberos/claims/:action"
        | "/admin-api/saml-assertions/:action"
        | "/admin-api/userinfo-claims/:action"
        | "/admin-api/scheduler/:action"
        | "/admin-api/xacml/:action"
        | "/admin-api/xacml/authzen/:action" => Some(Handler::View),
        "/admin-api/acme/:action"
        | "/admin-api/est/:action"
        | "/admin-api/gnap/:action"
        | "/admin-api/hardware-tokens/:action"
        | "/admin-api/uma/:action"
        | "/admin-api/scep/:action"
        | "/admin-api/verifier-request/:action"
        | "/admin-api/verifications/:action"
        | "/admin-api/vc-status/:action"
        | "/admin-api/credential-claims/:action"
        | "/admin-api/ssf/:action"
        | "/admin-api/caep/:action"
        | "/admin-api/risc/:action"
        | "/admin-api/signals/:action"
        | "/admin-api/truststores/:action"
        | "/admin-api/authorization-servers/:action"
        | "/admin-api/tls/trust/:action"
        | "/admin-api/pki/trust/:action"
        | "/admin-api/console/certificates/:action"
        | "/admin-api/console/pki/:action"
        | "/admin-api/spiffe/:action"
        | "/admin-api/spiffe/entries/:action"
        | "/admin-api/spiffe/brokers/:action"
        | "/admin-api/spiffe/agents/:action"
        | "/admin-api/kerberos/principals/:action"
        | "/admin-api/kerberos/trusts/:action"
        | "/admin-api/federation/:action"
        | "/admin-api/saml11/:action"
        | "/admin-api/saml2/:action"
        | "/admin-api/risk/:action"
        | "/admin-api/conditional-access/:action"
        | "/admin-api/attribute-sources/:action"
        | "/admin-api/devices/:action"
        | "/admin-api/passkey-report/:action" => Some(Handler::Family),
        _ => None,
    }
}
