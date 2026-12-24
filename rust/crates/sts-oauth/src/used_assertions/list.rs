// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE HISTORY READ (`used_assertions.js`'s `list()`): the ambient realm's
//! live rows, the newest first.
//!
//! A text search is done here and not in the database, where the four
//! columns it reads are sealed: the newest rows that the other filters match
//! are opened and searched, and the answer says when that was not all.

use std::sync::PoisonError;

use sts_store::driver::UsedAsked;

use super::{Row, UsedAssertions};

/// `SEARCH_WINDOW`: how many rows one search opens.
pub const SEARCH_WINDOW: i64 = 5000;

/// Which rows are wanted; '' matches all. The names are the caller's to
/// have checked against the closed lists.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    pub text: String,
    pub format: String,
    pub used_as: String,
    pub state: String,
}

/// A page of rows, opened.
#[derive(Clone, Debug, Default)]
pub struct Listed {
    pub rows: Vec<Row>,
    pub matched: usize,
    pub live: usize,
    /// How many rows a text search read, where it did not read them all.
    pub searched: Option<usize>,
}

fn says(row: &Row, needle: &str) -> bool {
    [&row.issuer, &row.identifier, &row.client_id, &row.subject]
        .map(String::as_str)
        .join(" ")
        .to_lowercase()
        .contains(needle)
}

fn page(rows: Vec<Row>, limit: usize, offset: usize) -> Vec<Row> {
    rows.into_iter().skip(offset).take(limit).collect()
}

fn whole(count: i64) -> usize {
    usize::try_from(count).unwrap_or(0)
}

impl UsedAssertions {
    /// `list(opts)`, `limit` rows from `offset` on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn list(
        &self,
        wanted: &Wanted,
        limit: usize,
        offset: usize,
    ) -> Result<Listed, String> {
        let needle = wanted.text.to_lowercase();
        let now_ms = (self.now_ms)();
        if !self.store.holds() {
            return Ok(self.list_here(wanted, &needle, now_ms, limit, offset));
        }
        let searching = !needle.is_empty();
        let whole_page = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        let asked = UsedAsked {
            now_ms,
            format: wanted.format.clone(),
            used_as: wanted.used_as.clone(),
            state: wanted.state.clone(),
            limit: if searching {
                SEARCH_WINDOW
            } else {
                whole_page(limit)
            },
            offset: if searching { 0 } else { whole_page(offset) },
        };
        let realm = sts_core::realm::current_id();
        let found = self.store.list(&realm, &asked).await?;
        let rows: Vec<Row> =
            found.rows.iter().map(|row| self.opened_row(row)).collect();
        if !searching {
            return Ok(Listed {
                rows,
                matched: whole(found.total),
                live: whole(found.live),
                searched: None,
            });
        }
        let read = rows.len();
        let hits: Vec<Row> =
            rows.into_iter().filter(|row| says(row, &needle)).collect();
        Ok(Listed {
            matched: hits.len(),
            rows: page(hits, limit, offset),
            live: whole(found.live),
            searched: (whole(found.total) > read).then_some(read),
        })
    }

    fn list_here(
        &self,
        wanted: &Wanted,
        needle: &str,
        now_ms: i64,
        limit: usize,
        offset: usize,
    ) -> Listed {
        let realm = sts_core::realm::current_id();
        let held = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        let live = held
            .iter()
            .filter(|((of, _), row)| *of == realm && row.expires_at >= now_ms);
        let live: Vec<&Row> = live.map(|(_, row)| row).collect();
        let is = |asked: &str, held: &str| asked.is_empty() || asked == held;
        let mut rows: Vec<Row> = live
            .iter()
            .filter(|row| {
                is(&wanted.format, &row.format)
                    && is(&wanted.used_as, &row.used_as)
                    && is(&wanted.state, &row.state)
                    && (needle.is_empty() || says(row, needle))
            })
            .map(|row| (*row).clone())
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.used_at));
        Listed {
            matched: rows.len(),
            rows: page(rows, limit, offset),
            live: live.len(),
            searched: None,
        }
    }

    /// Whether a database holds the history, and the most rows a realm may
    /// have.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held_by(&self) -> (bool, i64) {
        (self.store.holds(), self.cap())
    }
}
