// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a check answered, in the words an operator and a relying party read.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

/// One check of a presentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: Cow<'static, str>,
    pub ok: bool,
    pub detail: String,
}

/// The checks of one presentation, in the order they were made. It holds
/// when there is at least one and every one passed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checks(Vec<Check>);

impl Checks {
    /// Records one, and answers whether it passed.
    #[tracing::instrument(level = "trace", skip(self, detail))]
    pub fn add(
        &mut self,
        name: &'static str,
        ok: bool,
        detail: impl Into<String>,
    ) -> bool {
        self.0.push(Check {
            name: Cow::Borrowed(name),
            ok,
            detail: detail.into(),
        });
        ok
    }

    /// Those of another report, after these.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn extend(&mut self, more: &Checks) {
        self.0.extend_from_slice(&more.0);
    }

    /// The same, each under a name that says whose check it is.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn extend_named(&mut self, prefix: &str, more: &Checks) {
        self.0.extend(more.0.iter().map(|one| Check {
            name: Cow::Owned(format!("{prefix}{}", one.name)),
            ..one.clone()
        }));
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        !self.0.is_empty() && self.0.iter().all(|one| one.ok)
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn list(&self) -> &[Check] {
        &self.0
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn to_json(&self) -> Json {
        self.0
            .iter()
            .map(|c| json!({ "name": c.name, "ok": c.ok, "detail": c.detail }))
            .collect()
    }
}

/// A sentence with exactly one full stop at its end.
#[tracing::instrument(level = "trace", skip_all)]
pub fn sentence(text: &str) -> String {
    format!("{}.", text.trim_end_matches('.'))
}
