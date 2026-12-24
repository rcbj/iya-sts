// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// THE OPERATIONS NOT YET PORTED, by name. `routing.rs`'s match is
// exhaustive over the model's operations, and these are its last arm: an
// operation the model adds fails to compile until it is routed there or
// named here, and porting one is moving its name from here to there.

/// The pattern of every operation not yet ported.
macro_rules! not_yet_ported {
    () => {
        Operation::GetStsMetadata
        | Operation::GetCryptoMetadata
        | Operation::GetEncryption
        | Operation::RotateDataKeys
        | Operation::ReencryptDataKeys
        | Operation::CountDataKeys
        | Operation::RotateKek
        | Operation::GetCells
        | Operation::GetCellPeople
        | Operation::RehomePerson
        | Operation::GetBroadcast
        | Operation::SendBroadcast
        | Operation::GetListeners
        | Operation::SetListeners
        | Operation::SetListenerApplications
        | Operation::GetRisk
        | Operation::GetRiskMetrics
        | Operation::GetGeolocation
        | Operation::UploadRiskDataset
        | Operation::ImportRiskDataset
        | Operation::ActivateRiskDataset
        | Operation::ReloadRiskDatasetVersion
        | Operation::RollbackRiskDataset
        | Operation::AcceptRiskProviderTerms
        | Operation::DeleteRiskDatasetVersion
        | Operation::GetCaches
        | Operation::GetDatabase
        | Operation::GetSecrets
        | Operation::GetDebugger
        | Operation::GetKeys
        | Operation::GetKeyHistoryCertificate
        | Operation::GetKeyHistory
        | Operation::ExportKey
        | Operation::RotateSigningKeys
        | Operation::RotateSigningKeysEmergency
        | Operation::GetMetrics
        | Operation::GetUserSelfIssuedSubjects
        | Operation::GetUserPublishedDids
        | Operation::RotateServiceAccountPassword
        | Operation::EnrolUserSelfIssuedSubject
        | Operation::RemoveUserSelfIssuedSubject
        | Operation::SetUserPreferredSelfIssuedSubject
        | Operation::DeactivateUserPublishedDid
        | Operation::BeginUserPasskeyUpgrade
        | Operation::ProveUserPasskeyUpgrade
        | Operation::FinishUserPasskeyUpgrade
        | Operation::CancelUserPasskeyUpgrade
        | Operation::GetDirectoryFederations
        | Operation::GetDirectorySpiffe
        | Operation::GenerateApplicationDidKey
        | Operation::SignApplicationDomainLinkage
        | Operation::RefreshApplicationMetadata
        | Operation::LoadProtectedResourceMetadata
        | Operation::BuildPkiRoot
        | Operation::PinPkiKeyPair
        | Operation::UnpinPkiKeyPair
        | Operation::GetPolicyTransfer
        | Operation::ExportPolicies
        | Operation::InspectPolicyExport
        | Operation::ImportPolicies
        | Operation::ClearPasskeyClient
        | Operation::ClearPasskeyClients
        | Operation::GetOauth2Monitor
        | Operation::GetGrants
        | Operation::RevokeGrant
        | Operation::GetClaimProviders
        | Operation::AddClaimProvider
        | Operation::UpdateClaimProvider
        | Operation::RemoveClaimProvider
        | Operation::RevokeClaimSourceLink
        | Operation::GetAttributeSources
        | Operation::AddAttributeSource
        | Operation::UpdateAttributeSource
        | Operation::RemoveAttributeSource
        | Operation::TestAttributeSource
        | Operation::RefreshAttributeSource
        | Operation::RefreshAttributeSourcePerson
        | Operation::GetSecretDestinations
        | Operation::AddSecretDestination
        | Operation::UpdateSecretDestination
        | Operation::RemoveSecretDestination
        | Operation::TestSecretDestination
        | Operation::GetPasskeyReport
        | Operation::ExportPasskeyReport
        | Operation::RecountPasskeyReport
        | Operation::GetPostLoginActivities
        | Operation::StartPostLoginActivity
        | Operation::PausePostLoginActivity
        | Operation::ResumePostLoginActivity
        | Operation::EndPostLoginActivity
        | Operation::GetAuditExport
        | Operation::AddAuditExportDestination
        | Operation::UpdateAuditExportDestination
        | Operation::RemoveAuditExportDestination
        | Operation::EnableAuditExportDestination
        | Operation::DisableAuditExportDestination
        | Operation::TestAuditExportDestination
        | Operation::GetScimClients
        | Operation::AddScimClient
        | Operation::UpdateScimClient
        | Operation::RemoveScimClient
        | Operation::IssueScimClientCertificate
        | Operation::TestScimClient
        | Operation::ReconcileScimClient
        | Operation::DeliverScimClientNow
        | Operation::RetryScimDelivery
        | Operation::RetryScimDeadLetters
        | Operation::PurgeScimDeadLetters
        | Operation::GetProviderCommands
        | Operation::SendAccountCommand
        | Operation::SendTenantCommand
        | Operation::RetryCommandDelivery
        | Operation::SetConsoleLanguage
        | Operation::GenerateClientSecret
        // New in the model since 2026-11-15 (the 2026-12-22 re-baseline).
        | Operation::GetApprovals
        | Operation::ApproveHeldAct
        | Operation::RefuseHeldAct
        | Operation::WithdrawHeldAct
        | Operation::RekeyPkiCaIntoHsm
        | Operation::GetNewAttributeSourceForm
        | Operation::GetNewSecretDestinationForm
        | Operation::GetOpenPgpKeys
        | Operation::IssueOpenPgpChallenge
        | Operation::RegisterOpenPgpKey
        | Operation::RemoveOpenPgpKey
        | Operation::PublishOpenPgpKey
        | Operation::WithdrawOpenPgpKey
        | Operation::SetMailEncryption
        | Operation::SetSmimeCertificate
        | Operation::EnrolPivCertificate
        | Operation::RecoverEscrowedPivKey
        | Operation::RevokeUserSshCertificate
        | Operation::IssueUserSshCertificate
        | Operation::GetUserSshCertificates
        | Operation::GetEscrowedPivKeys
        | Operation::GetCspReports
        | Operation::GetRegistrationPending
        | Operation::PostRegistrationApprove
        | Operation::PostRegistrationReject
        | Operation::GetRegistrationLinks
        | Operation::PostRegistrationLinksRevoke
        | Operation::RevealMaskedValue
    };
}
