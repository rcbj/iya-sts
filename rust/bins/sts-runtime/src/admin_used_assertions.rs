// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/used-assertions` (`usedAssertionsView()`): what was
//! accepted once and will not be again, for the realm asked.
//!
//! NOT PORTED: the history in the `ldif` store, which this runtime holds in
//! memory, and says so.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_mgmt_api::tables::tables;
use sts_oauth::used_assertions::list::{Listed, Wanted};
use sts_oauth::used_assertions::{public_row, Row};

use super::views::text_of;
use super::Setup;

/// The longest text a search is made of, in JavaScript's `length`.
const MOST_SOUGHT: usize = 200;

/// `publicRow()` with the names a page draws.
fn drawn(row: &Row) -> Json {
    let named = &tables().used_assertions;
    let mut out = public_row(row);
    for (member, label, names) in [
        ("format", "formatLabel", "formats"),
        ("use", "useLabel", "uses"),
    ] {
        let id = out[member].as_str().unwrap_or("").to_string();
        out[label] = match named[names].get(&id) {
            Some(label) => label.clone(),
            None => json!(id),
        };
    }
    out
}

/// A name of one of the closed lists; '' for any other, which filters
/// nothing.
fn one_of(query: &Query, member: &str, names: &str) -> String {
    let asked = text_of(query, member);
    let known = tables().used_assertions[names].get(&asked).is_some();
    if known {
        asked
    } else {
        String::new()
    }
}

impl Setup {
    /// The page asked for; the last one where the rows ended before it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn used_assertions(&self, query: &Query) -> Answered {
        match self.used_page(query).await {
            Ok((found, paging, wanted)) => {
                Answered::ok(self.used_json(&found, &paging, &wanted))
            }
            Err(why) => Answered {
                status: 500,
                body: json!({ "ok": false, "errors": [format!(
                    "The used-assertion history could not be read: {why}")] }),
                code: Some(codes::STS_API_0081),
            },
        }
    }

    async fn used_page(
        &self,
        query: &Query,
    ) -> Result<(Listed, Paging, Wanted), String> {
        let text = text_of(query, "q");
        let units: Vec<u16> = sts_registers::js::trim(&text)
            .encode_utf16()
            .take(MOST_SOUGHT)
            .collect();
        let wanted = Wanted {
            text: String::from_utf16_lossy(&units),
            format: one_of(query, "format", "formats"),
            used_as: one_of(query, "use", "uses"),
            state: one_of(query, "state", "states"),
        };
        let read = |total: usize| {
            let paging = Paging::of(query, total, Options::default());
            let whole = |n: i64| usize::try_from(n).unwrap_or(0);
            let (per, from) = (whole(paging.per_page), whole(paging.offset));
            (paging, per, from)
        };
        // As if every page were there, since how many there are is what the
        // store answers.
        let (_, per, from) = read(i32::MAX as usize);
        let first = self.used.list(&wanted, per, from).await?;
        let (paging, per, last) = read(first.matched);
        if last == from {
            return Ok((first, paging, wanted));
        }
        let again = self.used.list(&wanted, per, last).await?;
        Ok((again, paging, wanted))
    }

    fn used_json(
        &self,
        found: &Listed,
        paging: &Paging,
        wanted: &Wanted,
    ) -> Json {
        let (in_database, cap) = self.used.held_by();
        let mode = self.persistence.mode().as_str();
        let named = &tables().used_assertions;
        let note = if in_database {
            format!(
                "Held in the {mode} store, where recording a use is one \
                 atomic claim: every process against that store agrees at \
                 once, and the history survives a restart."
            )
        } else {
            "This history is held in this process and is gone at a restart."
                .to_string()
        };
        let search = found.searched.map_or(String::new(), |read| {
            format!(
                "The text search read the newest {read} rows matching the \
                 other filters, not all of them: in a database the searched \
                 columns are sealed and are searched here, in memory. Narrow \
                 it with the format, use or state filter."
            )
        });
        let mut out = json!({
            "store": mode, "persistent": in_database,
            "atomicAcrossProcesses": in_database, "storeNote": note,
            "cap": cap, "live": found.live, "matched": found.matched,
            "shown": found.rows.len(), "searchNote": search,
            "filter": { "q": wanted.text, "format": wanted.format,
                        "use": wanted.used_as, "state": wanted.state },
            "formats": named["formats"], "uses": named["uses"],
            "states": named["states"],
            "rows": found.rows.iter().map(drawn).collect::<Vec<_>>(),
            "paging": paging.to_json(),
        });
        let also = paging.to_json();
        for (member, value) in also.as_object().into_iter().flatten() {
            out[member] = value.clone();
        }
        out
    }
}
