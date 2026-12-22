// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `spire.api.server.bundle.v1.Bundle` and
//! `spire.api.server.trustdomain.v1.TrustDomain`: this trust domain's
//! bundle, and the federated ones a caller pushes in (`spiffe_api.ts`'s
//! `buildBundleHandlers()` and `buildTrustDomainHandlers()`). A bundle
//! endpoint's URL is recorded and never fetched.

use serde_json::json;
use sts_core::errors::codes;
use sts_spiffe::authority::bundle::{BundleAsk, Federated};
use sts_spiffe::proto::spire::api::server::bundle::v1 as wire;
use sts_spiffe::proto::spire::api::server::trustdomain::v1 as domains;
use sts_spiffe::proto::spire::api::types;
use tonic::{Code, Request};
use types::federation_relationship::BundleEndpointProfile as Profile;

use super::calls::Fault;
use super::ports::ambient;
use super::server_api::{Answer, ServerApi};
use super::wire::{
    count, document_from_proto, federated_to_proto, masked, ok_status, page,
};
use super::workload_api::no_wit;
use super::Spiffe;

/// One item's status in a batch.
type Item = Option<types::Status>;

fn name_of(asked: &str) -> String {
    asked.trim().to_lowercase()
}

fn shown(name: &str) -> &str {
    if name.is_empty() {
        "(none given)"
    } else {
        name
    }
}

fn not_held(message: String) -> Fault {
    Fault::new(Code::NotFound, codes::STS_SPIFFE_0061, message)
}

impl Spiffe {
    fn federated(&self) -> Result<Vec<Federated>, String> {
        self.authority()?.federated_bundles(&ambient())
    }

    fn federated_named(&self, name: &str) -> Result<Option<Federated>, String> {
        self.authority()?.federated_bundle(&ambient(), name)
    }

    /// `auditBundleChange()`.
    fn audit_bundle(&self, what: &str) -> Result<(), String> {
        let state = self.authority()?.state(&ambient())?;
        self.audit.audit(&json!({
            "action": "spiffe.bundle.change", "actor": "",
            "protocol": "SPIRE Server API", "channel": "grpc", "target": "",
            "summary": format!("The trust bundle changed: {what}"),
            "detail": { "sequence": state["sequence"] },
        }));
        Ok(())
    }

    /// `ca.setFederatedBundle()` for one item of a batch: the bundle now
    /// held, or the item's refusal.
    fn hold_bundle(
        &self,
        name: &str,
        ask: &BundleAsk,
        what: &str,
    ) -> Result<Result<Federated, Item>, String> {
        let authority = self.authority()?;
        let set = authority.set_federated_bundle(&ambient(), name, ask);
        if let Err(refused) = set {
            return Ok(Err(self.refused_item(
                refused.code.unwrap_or(codes::STS_SPIFFE_0041),
                Code::InvalidArgument,
                refused.reason,
                name,
            )));
        }
        self.audit_bundle(&format!("a {what} {name} was set"))?;
        let held = self.federated_named(name)?.ok_or_else(|| {
            format!("the bundle of {name} is gone as soon as it was set")
        })?;
        Ok(Ok(held))
    }

    /// An item refused because its bundle is here and `wants` says it must
    /// not be, or the other way round.
    fn unwanted(
        &self,
        name: &str,
        wants: bool,
        why: String,
    ) -> Result<Option<Item>, String> {
        let there = self.federated_named(name)?.is_some();
        if there == wants {
            return Ok(None);
        }
        let (code, status) = if there {
            (codes::STS_SPIFFE_0062, Code::AlreadyExists)
        } else {
            (codes::STS_SPIFFE_0061, Code::NotFound)
        };
        Ok(Some(self.refused_item(code, status, why, name)))
    }

    /// A batch of bundles. `wants` is whether each must be here already;
    /// `None` where it does not matter.
    fn set_bundles(
        &self,
        bundles: &[types::Bundle],
        mask: Option<&types::BundleMask>,
        wants: Option<bool>,
    ) -> Result<Vec<(Item, Option<types::Bundle>)>, Fault> {
        let _one = self.directory.alone();
        let mut out = Vec::new();
        for message in bundles {
            let name = name_of(&message.trust_domain);
            let unwanted = match wants {
                None => None,
                Some(true) => {
                    let why = format!("No bundle for {name} is held here.");
                    self.unwanted(&name, true, why)?
                }
                Some(false) => {
                    let why = format!(
                        "A bundle for {name} is already held; use \
                         BatchUpdateFederatedBundle or \
                         BatchSetFederatedBundle."
                    );
                    self.unwanted(&name, false, why)?
                }
            };
            if let Some(refused) = unwanted {
                out.push((refused, None));
                continue;
            }
            let ask = BundleAsk {
                document: document_from_proto(message),
                ..BundleAsk::default()
            };
            let what = "federated bundle for";
            out.push(match self.hold_bundle(&name, &ask, what)? {
                Ok(held) => {
                    (ok_status(), Some(federated_to_proto(&held, mask)))
                }
                Err(refused) => (refused, None),
            });
        }
        Ok(out)
    }

    /// `BatchDeleteFederatedBundle` for one trust domain. `mode` is what
    /// happens to the entries that federate with it.
    fn drop_bundle(&self, domain: &str, mode: i32) -> Result<Item, Fault> {
        use wire::batch_delete_federated_bundle_request::Mode;
        let registry = self.registry();
        let mut entries = registry.all_entries()?;
        entries.retain(|e| e.federates_with.iter().any(|t| t == domain));
        let mode = Mode::try_from(mode).ok();
        if !entries.is_empty() && mode == Some(Mode::Restrict) {
            return Ok(self.refused_item(
                codes::STS_SPIFFE_0063,
                Code::FailedPrecondition,
                format!(
                    "{} registration entry/entries federate with {domain}. \
                     Delete them first, or send mode DELETE to remove them \
                     with it, or DISSOCIATE to keep them and drop the \
                     federation.",
                    entries.len()
                ),
                domain,
            ));
        }
        let (own, authority) = self.domain()?;
        let part = |held: &mut sts_spiffe::registry::Registration| {
            held.federates_with.retain(|t| t != domain);
        };
        for entry in &entries {
            let id = &entry.id;
            let done = match mode {
                Some(Mode::Delete) => registry.delete_entry(id, ""),
                Some(Mode::Dissociate) => {
                    registry.update_entry(id, &part, &own, "").map(|_| ())
                }
                _ => Ok(()),
            };
            if let Err(refused) = done {
                tracing::debug!(
                    "spiffe: entry {id} still names {domain}: {}",
                    refused.errors.join(" ")
                );
            }
        }
        if !authority.delete_federated_bundle(&ambient(), domain)? {
            return Ok(self.refused_item(
                codes::STS_SPIFFE_0061,
                Code::NotFound,
                format!("No bundle for {domain} is held here."),
                domain,
            ));
        }
        self.audit_bundle(&format!(
            "a federated bundle for {domain} was deleted"
        ))?;
        Ok(ok_status())
    }

    /// A batch of relationships, as [`Spiffe::set_bundles`].
    fn set_relationships(
        &self,
        asked: &[types::FederationRelationship],
        mask: Option<&types::FederationRelationshipMask>,
        wants: bool,
    ) -> Result<Vec<(Item, Option<types::FederationRelationship>)>, Fault> {
        let _one = self.directory.alone();
        let mut out = Vec::new();
        for message in asked {
            let name = name_of(&message.trust_domain);
            let why = if wants {
                format!(
                    "No federation relationship with {name} is configured \
                     here."
                )
            } else {
                format!(
                    "A federation relationship with {name} is already here."
                )
            };
            if let Some(refused) = self.unwanted(&name, wants, why)? {
                out.push((refused, None));
                continue;
            }
            let document = match &message.trust_domain_bundle {
                Some(bundle) => document_from_proto(bundle),
                None => self
                    .federated_named(&name)?
                    .map_or_else(|| json!({ "keys": [] }), |b| b.document),
            };
            let (profile, id) = match &message.bundle_endpoint_profile {
                Some(Profile::HttpsSpiffe(p)) => {
                    ("https_spiffe", p.endpoint_spiffe_id.clone())
                }
                _ => ("https_web", String::new()),
            };
            let ask = BundleAsk {
                document,
                endpoint_url: message.bundle_endpoint_url.clone(),
                endpoint_profile: profile.into(),
                endpoint_spiffe_id: id,
            };
            let what = "federation relationship with";
            out.push(match self.hold_bundle(&name, &ask, what)? {
                Ok(held) => (ok_status(), Some(relationship(&held, mask))),
                Err(refused) => (refused, None),
            });
        }
        Ok(out)
    }
}

/// `relationshipProto()`.
fn relationship(
    held: &Federated,
    mask: Option<&types::FederationRelationshipMask>,
) -> types::FederationRelationship {
    let profile = if held.bundle_endpoint_profile == "https_spiffe" {
        Profile::HttpsSpiffe(types::HttpsspiffeProfile {
            endpoint_spiffe_id: held.endpoint_spiffe_id.clone(),
        })
    } else {
        Profile::HttpsWeb(types::HttpsWebProfile {})
    };
    let mut full = types::FederationRelationship {
        trust_domain: held.trust_domain.clone(),
        bundle_endpoint_url: held.bundle_endpoint_url.clone(),
        trust_domain_bundle: Some(federated_to_proto(held, None)),
        bundle_endpoint_profile: Some(profile),
    };
    masked!(
        full,
        mask,
        bundle_endpoint_url,
        bundle_endpoint_profile,
        trust_domain_bundle,
    );
    full
}

fn not_appended(message: &str) -> Fault {
    Fault::new(Code::PermissionDenied, codes::STS_SPIFFE_0060, message)
}

#[tonic::async_trait]
impl wire::bundle_server::Bundle for ServerApi {
    async fn count_bundles(
        &self,
        request: Request<wire::CountBundlesRequest>,
    ) -> Answer<wire::CountBundlesResponse> {
        self.ask("Bundle.CountBundles", request, |me, _, _| {
            Ok(wire::CountBundlesResponse {
                count: count(me.federated()?.len()),
            })
        })
        .await
    }

    async fn get_bundle(
        &self,
        request: Request<wire::GetBundleRequest>,
    ) -> Answer<types::Bundle> {
        self.method("Bundle.GetBundle")
            .unary(request, |call, ask| async move {
                let me = call.spiffe;
                me.ready().await?;
                let document = me.authority()?.bundle(&ambient()).await?;
                Ok(me.own_bundle(&document, ask.output_mask.as_ref())?)
            })
            .await
    }

    async fn append_bundle(
        &self,
        request: Request<wire::AppendBundleRequest>,
    ) -> Answer<types::Bundle> {
        let why = "This service will not append an authority to its OWN \
             bundle. An authority in a trust domain's bundle is a key \
             permitted to sign identities in that trust domain, and this \
             server holds no private key for one somebody else submits — so \
             appending would publish an authority that can issue nothing \
             here, which every workload in the trust domain would \
             nonetheless trust. To add an authority, rotate: POST \
             /admin-api/spiffe/rotate, or the button on /admin/spiffe. \
             Federated bundles are a different thing and are accepted — see \
             BatchCreateFederatedBundle.";
        self.never("Bundle.AppendBundle", request, not_appended(why))
            .await
    }

    async fn publish_jwt_authority(
        &self,
        request: Request<wire::PublishJwtAuthorityRequest>,
    ) -> Answer<wire::PublishJwtAuthorityResponse> {
        let why = "This service will not publish a JWT authority into its \
             own bundle, for the reason AppendBundle gives: it would \
             advertise a signing key nothing here holds. Rotate instead.";
        self.never("Bundle.PublishJWTAuthority", request, not_appended(why))
            .await
    }

    async fn publish_wit_authority(
        &self,
        request: Request<wire::PublishWitAuthorityRequest>,
    ) -> Answer<wire::PublishWitAuthorityResponse> {
        let why = "This service issues no WIT-SVIDs and holds no WIT \
             authority. See GET /spiffe for why: the Workload Identity \
             Token's format is not settled in a specification this service \
             could implement against, and inventing one would be inventing \
             a credential format.";
        self.never("Bundle.PublishWITAuthority", request, no_wit(why))
            .await
    }

    async fn list_federated_bundles(
        &self,
        request: Request<wire::ListFederatedBundlesRequest>,
    ) -> Answer<wire::ListFederatedBundlesResponse> {
        self.ask("Bundle.ListFederatedBundles", request, |me, _, ask| {
            let cap = me.number("spiffe.maxPageSize");
            let (rows, next_page_token) =
                page(me.federated()?, ask.page_size, &ask.page_token, cap);
            let mask = ask.output_mask.as_ref();
            Ok(wire::ListFederatedBundlesResponse {
                bundles: rows
                    .iter()
                    .map(|held| federated_to_proto(held, mask))
                    .collect(),
                next_page_token,
            })
        })
        .await
    }

    async fn get_federated_bundle(
        &self,
        request: Request<wire::GetFederatedBundleRequest>,
    ) -> Answer<types::Bundle> {
        self.ask("Bundle.GetFederatedBundle", request, |me, _, ask| {
            let name = name_of(&ask.trust_domain);
            let held = me.federated_named(&name)?.ok_or_else(|| {
                not_held(format!(
                    "This service holds no bundle for the trust domain {}.",
                    shown(&name)
                ))
            })?;
            Ok(federated_to_proto(&held, ask.output_mask.as_ref()))
        })
        .await
    }

    async fn batch_create_federated_bundle(
        &self,
        request: Request<wire::BatchCreateFederatedBundleRequest>,
    ) -> Answer<wire::BatchCreateFederatedBundleResponse> {
        use wire::batch_create_federated_bundle_response::Result as Row;
        const NAME: &str = "Bundle.BatchCreateFederatedBundle";
        self.tell(NAME, request, |me, _, ask| {
            let mask = ask.output_mask.as_ref();
            let rows = me.set_bundles(&ask.bundle, mask, Some(false))?;
            let row = |(status, bundle)| Row { status, bundle };
            Ok(wire::BatchCreateFederatedBundleResponse {
                results: rows.into_iter().map(row).collect(),
            })
        })
        .await
    }

    async fn batch_update_federated_bundle(
        &self,
        request: Request<wire::BatchUpdateFederatedBundleRequest>,
    ) -> Answer<wire::BatchUpdateFederatedBundleResponse> {
        use wire::batch_update_federated_bundle_response::Result as Row;
        const NAME: &str = "Bundle.BatchUpdateFederatedBundle";
        self.tell(NAME, request, |me, _, ask| {
            let mask = ask.output_mask.as_ref();
            let rows = me.set_bundles(&ask.bundle, mask, Some(true))?;
            let row = |(status, bundle)| Row { status, bundle };
            Ok(wire::BatchUpdateFederatedBundleResponse {
                results: rows.into_iter().map(row).collect(),
            })
        })
        .await
    }

    async fn batch_set_federated_bundle(
        &self,
        request: Request<wire::BatchSetFederatedBundleRequest>,
    ) -> Answer<wire::BatchSetFederatedBundleResponse> {
        use wire::batch_set_federated_bundle_response::Result as Row;
        const NAME: &str = "Bundle.BatchSetFederatedBundle";
        self.tell(NAME, request, |me, _, ask| {
            let mask = ask.output_mask.as_ref();
            let rows = me.set_bundles(&ask.bundle, mask, None)?;
            let row = |(status, bundle)| Row { status, bundle };
            Ok(wire::BatchSetFederatedBundleResponse {
                results: rows.into_iter().map(row).collect(),
            })
        })
        .await
    }

    async fn batch_delete_federated_bundle(
        &self,
        request: Request<wire::BatchDeleteFederatedBundleRequest>,
    ) -> Answer<wire::BatchDeleteFederatedBundleResponse> {
        use wire::batch_delete_federated_bundle_response::Result as Row;
        const NAME: &str = "Bundle.BatchDeleteFederatedBundle";
        self.tell(NAME, request, |me, _, ask| {
            let _one = me.directory.alone();
            let mut results = Vec::new();
            for name in &ask.trust_domains {
                let trust_domain = name_of(name);
                results.push(Row {
                    status: me.drop_bundle(&trust_domain, ask.mode)?,
                    trust_domain,
                });
            }
            Ok(wire::BatchDeleteFederatedBundleResponse { results })
        })
        .await
    }
}

fn no_relationship(name: &str) -> Fault {
    not_held(format!(
        "No federation relationship with {} is configured here.",
        shown(name)
    ))
}

#[tonic::async_trait]
impl domains::trust_domain_server::TrustDomain for ServerApi {
    async fn list_federation_relationships(
        &self,
        request: Request<domains::ListFederationRelationshipsRequest>,
    ) -> Answer<domains::ListFederationRelationshipsResponse> {
        const NAME: &str = "TrustDomain.ListFederationRelationships";
        self.ask(NAME, request, |me, _, ask| {
            let cap = me.number("spiffe.maxPageSize");
            let (rows, next_page_token) =
                page(me.federated()?, ask.page_size, &ask.page_token, cap);
            let mask = ask.output_mask.as_ref();
            Ok(domains::ListFederationRelationshipsResponse {
                federation_relationships: rows
                    .iter()
                    .map(|held| relationship(held, mask))
                    .collect(),
                next_page_token,
            })
        })
        .await
    }

    async fn get_federation_relationship(
        &self,
        request: Request<domains::GetFederationRelationshipRequest>,
    ) -> Answer<types::FederationRelationship> {
        const NAME: &str = "TrustDomain.GetFederationRelationship";
        self.ask(NAME, request, |me, _, ask| {
            let name = name_of(&ask.trust_domain);
            let held = me.federated_named(&name)?;
            let held = held.ok_or_else(|| no_relationship(&name))?;
            Ok(relationship(&held, ask.output_mask.as_ref()))
        })
        .await
    }

    async fn batch_create_federation_relationship(
        &self,
        request: Request<domains::BatchCreateFederationRelationshipRequest>,
    ) -> Answer<domains::BatchCreateFederationRelationshipResponse> {
        use domains::batch_create_federation_relationship_response as answer;
        const NAME: &str = "TrustDomain.BatchCreateFederationRelationship";
        self.tell(NAME, request, |me, _, ask| {
            let rows = me.set_relationships(
                &ask.federation_relationships,
                ask.output_mask.as_ref(),
                false,
            )?;
            let row = |(status, federation_relationship)| answer::Result {
                status,
                federation_relationship,
            };
            Ok(domains::BatchCreateFederationRelationshipResponse {
                results: rows.into_iter().map(row).collect(),
            })
        })
        .await
    }

    async fn batch_update_federation_relationship(
        &self,
        request: Request<domains::BatchUpdateFederationRelationshipRequest>,
    ) -> Answer<domains::BatchUpdateFederationRelationshipResponse> {
        use domains::batch_update_federation_relationship_response as answer;
        const NAME: &str = "TrustDomain.BatchUpdateFederationRelationship";
        self.tell(NAME, request, |me, _, ask| {
            let rows = me.set_relationships(
                &ask.federation_relationships,
                ask.output_mask.as_ref(),
                true,
            )?;
            let row = |(status, federation_relationship)| answer::Result {
                status,
                federation_relationship,
            };
            Ok(domains::BatchUpdateFederationRelationshipResponse {
                results: rows.into_iter().map(row).collect(),
            })
        })
        .await
    }

    async fn batch_delete_federation_relationship(
        &self,
        request: Request<domains::BatchDeleteFederationRelationshipRequest>,
    ) -> Answer<domains::BatchDeleteFederationRelationshipResponse> {
        use domains::batch_delete_federation_relationship_response as answer;
        const NAME: &str = "TrustDomain.BatchDeleteFederationRelationship";
        self.tell(NAME, request, |me, _, ask| {
            let _one = me.directory.alone();
            let mut results = Vec::new();
            for name in &ask.trust_domains {
                let trust_domain = name_of(name);
                let had = me
                    .authority()?
                    .delete_federated_bundle(&ambient(), &trust_domain)?;
                let status = if had {
                    me.audit_bundle(&format!(
                        "a federation relationship with {trust_domain} was \
                         deleted"
                    ))?;
                    ok_status()
                } else {
                    me.refused_item(
                        codes::STS_SPIFFE_0061,
                        Code::NotFound,
                        format!(
                            "No federation relationship with {trust_domain}."
                        ),
                        &trust_domain,
                    )
                };
                results.push(answer::Result {
                    status,
                    trust_domain,
                });
            }
            Ok(domains::BatchDeleteFederationRelationshipResponse { results })
        })
        .await
    }

    async fn refresh_bundle(
        &self,
        request: Request<domains::RefreshBundleRequest>,
    ) -> Answer<()> {
        self.ask("TrustDomain.RefreshBundle", request, |me, _, ask| {
            let name = name_of(&ask.trust_domain);
            let held = me.federated_named(&name)?;
            let held = held.ok_or_else(|| no_relationship(&name))?;
            let url = match held.bundle_endpoint_url.as_str() {
                "" => "(none)",
                url => url,
            };
            Err(Fault::new(
                Code::Unimplemented,
                codes::STS_SPIFFE_0067,
                format!(
                    "This service records a bundle endpoint URL and never \
                     fetches it. Fetching a URL somebody registered, to \
                     obtain a key that will then verify credentials, is a \
                     server-side request forgery with a specification \
                     citation attached — and nothing here authenticates the \
                     caller who registered it. The same refusal this \
                     service gives WS-Federation's wreqptr and a client's \
                     jwks_uri. Push the bundle in instead: \
                     BatchSetFederatedBundle, POST \
                     /admin-api/spiffe/federation-set, or the form on \
                     /admin/spiffe. The URL recorded for {name} is {url}."
                ),
            ))
        })
        .await
    }
}
