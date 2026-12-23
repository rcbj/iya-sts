// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oid4vc/vc_jsonld.ts` and the parts of jsonld.js 9 under it: JSON-LD 1.1
//! expansion, compaction and conversion to RDF, for the documents a Data
//! Integrity proof covers.
//!
//! **NOTHING IS EVER FETCHED.** The loader holds the contexts this service
//! ships ([`contexts`]) and refuses every other, so a document cannot make
//! this service dial an address or sign over a context somebody changed.
//!
//! **SAFE MODE, ALWAYS.** What a JSON-LD processor would drop — a member no
//! context defines, a relative identifier, a malformed language — is
//! refused here: a member dropped before signing is one the signature does
//! not cover and the reader still sees.
//!
//! A port of jsonld.js rather than a crate, for two reasons. The bytes that
//! are signed have to be the ones Node signs, down to how a number is
//! written and which of a processor's choices its library makes; and a
//! hostile document has to be bounded ([`Work`]), where the crates run
//! until they finish.

pub mod contexts;

mod compact;
mod context;
mod expand;
mod to_rdf;
pub(crate) mod url;
mod value;

use std::cell::Cell;
use std::collections::BTreeMap;

use serde_json::Value as Json;

use crate::rdf::{self, Quad};
use crate::{CryptoError, CryptoResult};

use self::contexts::Loader;

/// The most work one document may cost. A credential with every context
/// this service holds costs under a hundredth of it.
const WORK_LIMIT: u64 = 60_000_000;

/// What is left of the work one document may cost, counted where the
/// algorithms are worse than linear: a context copied, a prefix written out,
/// values compared, a blank node hashed. About one unit a byte or a step.
///
/// `rdf-canonize` bounds only the last, and only by the number of calls;
/// Node runs the rest on its one thread for as long as they take.
#[derive(Debug)]
pub struct Work {
    left: Cell<u64>,
}

impl Default for Work {
    fn default() -> Work {
        Work::limited(WORK_LIMIT)
    }
}

impl Work {
    // A hot path: no span.
    pub(crate) fn limited(limit: u64) -> Work {
        Work {
            left: Cell::new(limit),
        }
    }

    /// Takes `units` of it where nothing can be refused; the next
    /// [`Work::spend`] is.
    // A hot path: no span.
    pub(crate) fn charge(&self, units: usize) {
        self.left.set(self.left.get().saturating_sub(units as u64));
    }

    /// Takes `units` of it, or refuses the document.
    // A hot path: no span.
    pub(crate) fn spend(&self, units: usize) -> CryptoResult<()> {
        match self.left.get().checked_sub(units as u64) {
            Some(left) if left > 0 => {
                self.left.set(left);
                Ok(())
            }
            _ => {
                self.left.set(0);
                Err(CryptoError::new(
                    "the JSON-LD document takes more work to canonicalize \
                     than this service spends on one.",
                ))
            }
        }
    }
}

/// How `@direction` is written in RDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdfDirection {
    /// Not at all: a document that has one is refused.
    Unset,
    I18nDatatype,
}

/// One JSON-LD operation: its loader, its base and its budget.
#[derive(Debug)]
pub struct JsonLd {
    loader: Loader,
    /// jsonld.js's `base` option: `None` is `null`.
    base: Option<String>,
    direction: RdfDirection,
    work: Work,
}

/// "Safe mode validation error.", jsonld.js's one sentence for whatever it
/// would have dropped.
// A hot path: no span.
fn unsafe_input(code: &str) -> CryptoError {
    tracing::debug!(code, "JSON-LD safe mode refused the document");
    CryptoError::new("Safe mode validation error.")
}

impl Default for JsonLd {
    fn default() -> JsonLd {
        JsonLd::new()
    }
}

impl JsonLd {
    /// As `vc_jsonld.ts` calls jsonld.js.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new() -> JsonLd {
        JsonLd {
            loader: Loader::All,
            base: None,
            direction: RdfDirection::I18nDatatype,
            work: Work::default(),
        }
    }

    /// As `bbs2023.js`'s pre-1.1 format calls it: its own three contexts,
    /// an empty base and no direction.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn legacy() -> JsonLd {
        JsonLd {
            loader: Loader::Legacy,
            base: Some(String::new()),
            direction: RdfDirection::Unset,
            work: Work::default(),
        }
    }

    /// `expand()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn expand(&self, document: &Json) -> CryptoResult<Vec<Json>> {
        self.expand_document(document)
    }

    /// `compact()`: the document under `context`, no identifier relative.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn compact(
        &self,
        document: &Json,
        context: &Json,
    ) -> CryptoResult<Json> {
        self.compact_document(document, context)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn dataset(&self, document: &Json) -> CryptoResult<Vec<Quad>> {
        let expanded = self.expand_document(document)?;
        self.to_rdf(expanded)
    }

    /// `toNQuads()`: the document's statements, sorted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_nquads(&self, document: &Json) -> CryptoResult<String> {
        rdf::serialize(&self.dataset(document)?, &self.work)
    }

    /// `canonize()`: the document's RDFC-1.0 canonical N-Quads, and the
    /// canonical label each blank node was given.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn canonize(
        &self,
        document: &Json,
    ) -> CryptoResult<(String, BTreeMap<String, String>)> {
        rdf::canonize(&self.dataset(document)?, &self.work)
    }

    /// `canonizeNQuads()`: the same of statements already written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn canonize_nquads(
        &self,
        nquads: &str,
    ) -> CryptoResult<(String, BTreeMap<String, String>)> {
        rdf::canonize(&rdf::parse(nquads)?, &self.work)
    }
}
