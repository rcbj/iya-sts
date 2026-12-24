// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REPORT MAY READ (`report/catalog.ts`): the sources, the fields of
//! each with their types and what may be done with them, and the predefined
//! queries. A source or a field that is not here is refused, so a credential
//! attribute cannot be asked for: none is a field.
//!
//! The data is Node's own, written by `tests/tools/export-report-catalog.js`.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};

static DATA: LazyLock<Json> = LazyLock::new(|| {
    // The file is this crate's own; one that did not parse has no source,
    // and every query is then refused.
    serde_json::from_str(include_str!("generated/catalog.json")).unwrap_or_else(
        |e| {
            tracing::error!("report: the catalog could not be read: {e}");
            Json::Null
        },
    )
});

static EVERY: LazyLock<Catalog> = LazyLock::new(|| {
    Catalog(DATA["sources"].as_array().cloned().unwrap_or_default())
});

/// The sources a report may name.
#[derive(Clone, Debug)]
pub struct Catalog(Vec<Json>);

fn texts(value: &Json) -> Vec<String> {
    let list = value.as_array().into_iter().flatten();
    list.filter_map(Json::as_str).map(str::to_string).collect()
}

/// Whether a field's flag (`filter`, `sort`, `group`) is on.
// A hot path, one member's reading: no span.
pub fn flag(field: &Json, name: &str) -> bool {
    field[name] == json!(true)
}

impl Catalog {
    /// The service's own.
    // A hot path: no span.
    pub fn every() -> &'static Catalog {
        &EVERY
    }

    /// One of other sources, for a check of the grammar.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(sources: Vec<Json>) -> Catalog {
        Catalog(sources)
    }

    // A hot path: no span.
    pub fn list(&self) -> &[Json] {
        &self.0
    }

    // A hot path: no span.
    pub fn source(&self, id: &str) -> Option<&Json> {
        self.0.iter().find(|one| one["id"] == json!(id))
    }

    // A hot path: no span.
    pub fn field(&self, source: &str, id: &str) -> Option<&Json> {
        let fields = self.source(source)?["fields"].as_array()?;
        fields.iter().find(|one| one["id"] == json!(id))
    }

    /// The type of a field, or '' where there is none.
    // A hot path: no span.
    pub fn type_of(&self, source: &str, id: &str) -> &str {
        let field = self.field(source, id);
        field.and_then(|f| f["type"].as_str()).unwrap_or("")
    }

    /// `adminOnly()`: a source for report administrators (#2126).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn admin_only(&self, source: &str) -> bool {
        self.source(source).is_some_and(|s| flag(s, "adminOnly"))
    }

    /// `authzenInputs()`: what an AuthZEN search is asked with, each a
    /// filter that must be there; `None` for every other source.
    #[tracing::instrument(level = "debug")]
    pub fn authzen_inputs(source: &str) -> Option<Vec<String>> {
        let inputs = &DATA["authzenInputs"][source];
        inputs.is_array().then(|| texts(inputs))
    }

    /// `indexedFor()`: the operators an index answers for a field.
    // A hot path: no span.
    pub fn indexed_for(&self, source: &str, field: &str) -> Vec<String> {
        let held = self.field(source, field);
        held.map(|f| texts(&f["indexed"])).unwrap_or_default()
    }

    /// `indexedPhrases()`: the indexed fields as a refusal names them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn indexed_phrases(&self, source: &str) -> Vec<String> {
        let fields = self.source(source).and_then(|s| s["fields"].as_array());
        let phrase = |field: &Json| {
            let by = texts(&field["indexed"]);
            if by.is_empty() {
                return None;
            }
            let only = match texts(&field["indexedValues"]) {
                values if values.is_empty() => String::new(),
                values => format!(" {}", values.join(" or ")),
            };
            let id = field["id"].as_str().unwrap_or("");
            Some(format!("{id} ({}{only})", by.join(", ")))
        };
        fields.into_iter().flatten().filter_map(phrase).collect()
    }

    /// `operatorsFor()`: the comparisons a field's type takes.
    // A hot path: no span.
    pub fn operators_for(kind: &str) -> Vec<String> {
        texts(&DATA["operators"][kind])
    }

    /// The credential attributes, which no source may name.
    #[tracing::instrument(level = "debug")]
    pub fn credential_ids() -> Vec<String> {
        texts(&DATA["credentials"])
    }
}
