// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The documents a client reads first (RFC 7644 section 4): the
//! ServiceProviderConfig, the ResourceTypes and the Schemas, as this
//! service answers them.

use serde_json::{json, Value};

use crate::error::Thrown;
use crate::realm_schema::RealmSchema;
use crate::schema::{unknown_resource_type, ResourceKind};

/// The schema of a list.
pub const LIST_SCHEMA: &str =
    "urn:ietf:params:scim:api:messages:2.0:ListResponse";

// How many documents a list carries: the default page.
const PAGE: usize = 20;

fn list(documents: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "Resources": documents,
        "startIndex": 1,
        "itemsPerPage": PAGE,
        "totalResults": documents.len(),
    })
}

/// `/Schemas`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn schemas(realm: &RealmSchema) -> Value {
    let all = realm.schemas().all();
    realm.publish_schemas(list(all.iter().map(|s| s.describe()).collect()))
}

/// `/Schemas/{id}`, the id a URN or a schema's name.
#[tracing::instrument(level = "debug", skip(realm))]
pub fn schema(realm: &RealmSchema, id: &str) -> Result<Value, Thrown> {
    let found = realm
        .schemas()
        .all()
        .into_iter()
        .find(|s| s.id == id || s.name == id)
        .ok_or_else(|| {
            Thrown::scim(404, None, format!("Schema {id} not found"))
        })?;
    Ok(realm.publish_schemas(found.describe()))
}

/// `/ResourceTypes`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resource_types(realm: &RealmSchema) -> Value {
    let both = [ResourceKind::User, ResourceKind::Group];
    let types = both
        .iter()
        .map(|k| realm.schemas().resource_type(*k))
        .collect();
    realm.publish_resource_types(list(types))
}

/// `/ResourceTypes/{id}`.
#[tracing::instrument(level = "debug", skip(realm))]
pub fn resource_type(realm: &RealmSchema, id: &str) -> Result<Value, Thrown> {
    let kind = [ResourceKind::User, ResourceKind::Group]
        .into_iter()
        .find(|k| k.name() == id)
        .ok_or_else(|| unknown_resource_type(id))?;
    let document = realm.schemas().resource_type(kind);
    Ok(realm.publish_resource_types(document))
}

/// What the ServiceProviderConfig says besides the schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `scim.maxResults`.
    pub max_results: u64,
    /// `scim.bulkMaxOperations`.
    pub bulk_max_operations: u64,
    /// `scim.bulkMaxPayloadSize`.
    pub bulk_max_payload_size: u64,
}

/// `/ServiceProviderConfig`. `schemes` are the authentication schemes in
/// force, in the order they are published, each already marked where it is
/// the primary one; `base` is this service's address in the request's realm.
#[tracing::instrument(level = "debug", skip(schemes))]
pub fn service_provider_config(
    limits: &Limits,
    schemes: &[Value],
    base: &str,
) -> Value {
    json!({
        "schemas": [
            "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
        ],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": format!("{base}/scim/v2/ServiceProviderConfig"),
        },
        "patch": { "supported": true },
        "bulk": {
            "supported": true,
            "maxOperations": limits.bulk_max_operations,
            "maxPayloadSize": limits.bulk_max_payload_size,
        },
        "filter": { "supported": true, "maxResults": limits.max_results },
        "changePassword": { "supported": false },
        "sort": { "supported": true },
        "etag": { "supported": false },
        "authenticationSchemes": schemes,
        "documentationUri": format!("{base}/scim"),
    })
}
