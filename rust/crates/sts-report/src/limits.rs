// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The caps on a report (`report/limits.ts`). Each is a setting, read when
//! it is asked, so an operator's change holds from the next request.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::settings::{DefaultValue, Settings};

/// Where a cap is read.
#[derive(Clone)]
enum From {
    Settings(Arc<Settings>),
    /// `Limits.fixed()`: these, and the settings' defaults for the rest.
    Fixed(Json),
}

/// The caps.
#[derive(Clone)]
pub struct Limits(From);

macro_rules! caps {
    ($($(#[$doc:meta])* $name:ident = $key:literal;)*) => {
        impl Limits {
            $($(#[$doc])*
            // A hot path, a setting's reading: no span.
            pub fn $name(&self) -> i64 {
                self.pick($key)
            })*
        }
    };
}

caps! {
    sync_max_rows = "report.syncMaxRows";
    sync_max_bytes = "report.syncMaxBytes";
    sync_max_ms = "report.syncMaxMs";
    async_max_ms = "report.asyncMaxMs";
    async_max_rows = "report.asyncMaxRows";
    async_max_bytes = "report.asyncMaxBytes";
    pdf_max_rows = "report.pdfMaxRows";
    pdf_max_pages = "report.pdfMaxPages";
    max_concurrent_per_realm = "report.maxConcurrentPerRealm";
    max_concurrent_per_subject = "report.maxConcurrentPerSubject";
    artifact_retention_s = "report.artifactRetentionS";
    job_retention_s = "report.jobRetentionS";
    /// ASVS 5.0.0 5.2.4 (#2321).
    artifacts_per_person = "report.artifactsPerPerson";
    /// ASVS 5.0.0 5.2.4 (#2321).
    artifact_bytes_per_person = "report.artifactBytesPerPerson";
}

impl Limits {
    /// The realm's own, as its settings are now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(settings: Arc<Settings>) -> Limits {
        Limits(From::Settings(settings))
    }

    /// Caps that ask no settings; one that is not given is its default.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fixed(given: Json) -> Limits {
        Limits(From::Fixed(given))
    }

    fn pick(&self, key: &str) -> i64 {
        let given = match &self.0 {
            From::Settings(settings) => return settings.value_of(key).as_int(),
            From::Fixed(given) => {
                given[key.trim_start_matches("report.")].as_i64()
            }
        };
        given.unwrap_or_else(|| {
            match sts_core::settings::row(key).map(|row| row.default) {
                Some(DefaultValue::Int(n)) => n,
                _ => 0,
            }
        })
    }
}
