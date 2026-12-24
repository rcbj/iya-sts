// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REPORTS API'S OPENAPI DOCUMENT (`report/openapi.ts`), written in
//! `models/api/report.tsp`: what `GET /report-api/openapi.json` answers and
//! every answer is held to. The ids of the catalog's sources are bound in
//! here.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};

use crate::catalog::Catalog;

static GENERATED: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/openapi.report.json"))
        .unwrap_or_else(|e| {
            tracing::error!("report: the API's document cannot be read: {e}");
            Json::Null
        })
});

static BOUND: LazyLock<Json> = LazyLock::new(|| {
    let sources = Catalog::every().list().iter();
    let ids: Vec<&str> = sources.filter_map(|s| s["id"].as_str()).collect();
    let mut document = GENERATED.clone();
    named(&mut document, &ids.join(", "));
    let id =
        &mut document["components"]["schemas"]["Source"]["properties"]["id"];
    if let Some(id) = id.as_object_mut() {
        id.shift_remove("x-iya-catalog-sources");
        id.insert("enum".into(), json!(ids));
    }
    document
});

// `{{sources}}`, wherever a description says it.
fn named(value: &mut Json, sources: &str) {
    match value {
        Json::String(text) if text.contains("{{sources}}") => {
            *text = text.replace("{{sources}}", sources);
        }
        Json::Array(list) => list.iter_mut().for_each(|v| named(v, sources)),
        Json::Object(map) => map.values_mut().for_each(|v| named(v, sources)),
        _ => {}
    }
}

/// The document as the model states it.
// A hot path: no span.
pub fn generated() -> &'static Json {
    &GENERATED
}

/// The document for the catalog of this service.
// A hot path: no span.
pub fn document() -> &'static Json {
    &BOUND
}
