// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONFIGURED ATTRIBUTES OF AN ASSERTION, in the shape each builder
//! takes (`stats.samlAttributes()`, #444): SAML 2.0 names an attribute with
//! a format, SAML 1.1 splits its URI into a namespace and a name. One place
//! for the four families that issue one: SAML 2.0, SAML 1.1, WS-Federation
//! and WS-Trust.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_oauth::custom_claims::CustomClaims;
use sts_registers::applications::record::values_of;
use sts_registers::js;
use sts_saml::assertion::AttributeRow;
use sts_saml::saml11::Attribute11;

/// Whom an assertion is about and for.
#[derive(Clone, Copy, Debug, Default)]
pub struct About<'a> {
    pub subject: &'a str,
    pub audience: &'a str,
    /// Empty where no session is behind it.
    pub session_id: &'a str,
    /// The application whose settings govern, where it is not the audience.
    pub application: &'a str,
}

impl About<'_> {
    fn context(&self) -> Json {
        let mut context = json!({ "subject": self.subject,
            "audience": self.audience, "session_id": self.session_id });
        if !self.application.is_empty() {
            context["application"] = json!(self.application);
        }
        context
    }
}

/// The claim sets, for an assertion.
pub struct SamlClaims<'a>(pub &'a Option<Arc<dyn CustomClaims>>);

impl SamlClaims<'_> {
    fn rows(&self, set: &str, about: About<'_>) -> Vec<Json> {
        self.0.as_ref().map_or(Vec::new(), |sets| {
            sets.saml_attributes(set, &about.context())
        })
    }

    fn values(row: &Json) -> Vec<String> {
        match row.get("values") {
            Some(list) => values_of(Some(list)),
            None => vec![js::unless_null(row.get("value"))],
        }
    }

    /// Those of a SAML 2.0 assertion.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn saml2(&self, about: About<'_>) -> Vec<AttributeRow> {
        let rows = self.rows("saml2", about);
        rows.iter()
            .map(|row| AttributeRow {
                name: js::unless_null(row.get("name")),
                name_format: js::or_empty(row.get("nameFormat")),
                values: SamlClaims::values(row),
                ..AttributeRow::default()
            })
            .collect()
    }

    /// Those of a SAML 1.1 assertion.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn saml11(&self, about: About<'_>) -> Vec<Attribute11> {
        let rows = self.rows("saml11", about);
        rows.iter()
            .map(|row| Attribute11 {
                name: js::unless_null(row.get("name")),
                namespace: js::or_empty(row.get("namespace")),
                values: SamlClaims::values(row),
            })
            .collect()
    }
}
