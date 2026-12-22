// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An application's entry, as GNAP's rules read one
//! (`common/applications.js`): its fields by their directory attribute.

use serde_json::{Map, Value as Json};

use crate::js;

/// The kind of a client instance's entry.
pub const KIND_CLIENT: &str = "gnap-client";
/// The kind of a resource server's entry.
pub const KIND_RS: &str = "gnap-resource-server";

/// One entry of the application register.
#[derive(Clone, Default, PartialEq)]
pub struct Application {
    pub identifier: String,
    pub name: String,
    pub kinds: Vec<String>,
    pub allowed_protocols: Vec<String>,
    /// Who registered it; empty for one only seen.
    pub registered_by: String,
    pub fields: Map<String, Json>,
    /// The `gnapFinishUri` values that may be used in this mode
    /// (`returnAddressesOf()`): never one merely seen in product mode.
    pub finish_uris: Vec<String>,
}

/// Never the fields: a shared key is among them.
impl std::fmt::Debug for Application {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Application")
            .field("identifier", &self.identifier)
            .finish_non_exhaustive()
    }
}

impl Application {
    /// An entry with an identifier and nothing else.
    // A hot path, one allocation: no span.
    pub fn named(identifier: &str) -> Application {
        Application {
            identifier: identifier.to_string(),
            ..Application::default()
        }
    }

    /// The values of an attribute.
    // A hot path, asked for every entry of a listing: no span.
    pub fn values(&self, attribute: &str) -> Vec<String> {
        let one = |v: &Json| Some(js::string(v)).filter(|t| !t.is_empty());
        match self.fields.get(attribute) {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Array(list)) => list
                .iter()
                .filter(|v| !v.is_null())
                .filter_map(one)
                .collect(),
            Some(value) => one(value).into_iter().collect(),
        }
    }

    /// The first value of an attribute.
    // A hot path, as above: no span.
    pub fn value(&self, attribute: &str) -> Option<String> {
        self.values(attribute).into_iter().next()
    }

    /// Whether GNAP reads this entry at all (`gnapApplications()`).
    // A hot path, asked of every entry: no span.
    pub fn is_gnap(&self) -> bool {
        self.kinds.iter().any(|k| k == KIND_CLIENT || k == KIND_RS)
            || self.allowed_protocols.iter().any(|p| p == "gnap")
            || self.value("gnapKey").is_some()
            || self.value("gnapInstanceId").is_some()
    }

    /// Whether a location is at or under one of its
    /// `gnapResourceServerUri`s. Under is a whole path segment on.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn serves(&self, location: &str) -> bool {
        self.values("gnapResourceServerUri").iter().any(|uri| {
            location.strip_prefix(uri.as_str()).is_some_and(|rest| {
                rest.is_empty()
                    || uri.ends_with('/')
                    || rest.starts_with(['/', '?', '#'])
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_location_is_served_at_a_segment_boundary() {
        let mut app = Application::named("rs");
        app.fields.insert(
            "gnapResourceServerUri".into(),
            json!(["https://rs.example", "https://b.example/x/"]),
        );
        for yes in [
            "https://rs.example",
            "https://rs.example/a",
            "https://rs.example?q",
            "https://b.example/x/y",
        ] {
            assert!(app.serves(yes), "{yes}");
        }
        for no in [
            "https://rs.example.other",
            "https://rs.example:8443/",
            "https://rs.example@other.example/",
            "https://b.example/x",
            "",
        ] {
            assert!(!app.serves(no), "{no}");
        }
    }

    #[test]
    fn debug_writes_no_field() {
        let mut app = Application::named("a");
        app.fields
            .insert("gnapSymmetricKey".into(), json!("s3cret"));
        assert!(!format!("{app:?}").contains("s3cret"));
    }
}
