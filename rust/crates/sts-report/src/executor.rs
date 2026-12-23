// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BYTES A FINISHED QUERY BECOMES (`report/executor.ts`). A result that
//! does not fit is refused, never cut: a PDF past its page cap, any format
//! past the byte cap. Writing stops where the cap is passed.

use sts_core::errors::codes;

use crate::formats::{csv_parts, json_parts, pdf_parts, Meta, Pieces};
use crate::limits::Limits;
use crate::query::Plan;
use crate::refusal::Refusal;
use crate::rows::Row;

/// The refusal of a result over the byte cap.
#[tracing::instrument(level = "debug")]
pub fn too_many_bytes() -> Refusal {
    Refusal::new(
        codes::STS_REPORT_0005,
        "result_too_large",
        "The result is above the byte cap.",
    )
    .logged()
}

/// The pieces of a result in the plan's format.
///
/// # Errors
/// A PDF past its page cap.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pieces<'a>(
    plan: &'a Plan,
    rows: &'a [Row],
    limits: &Limits,
    meta: Meta,
) -> Result<Pieces<'a>, Refusal> {
    match plan.format.as_str() {
        "csv" => Ok(csv_parts(plan, rows)),
        "pdf" => pdf_parts(plan, rows, meta, limits.pdf_max_pages())
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_REPORT_0005,
                    "result_too_large",
                    "A PDF cannot hold this many pages. Ask for CSV.",
                )
                .logged()
            }),
        _ => Ok(json_parts(plan, rows)),
    }
}

/// `finish()`: a result answered now, whole.
///
/// # Errors
/// The result is above the cap of the plan's execution.
#[tracing::instrument(level = "debug", skip_all)]
pub fn finish(
    plan: &Plan,
    rows: &[Row],
    limits: &Limits,
    meta: Meta,
) -> Result<Vec<u8>, Refusal> {
    let cap = if plan.sync {
        limits.sync_max_bytes()
    } else {
        limits.async_max_bytes()
    };
    let mut out = Vec::new();
    for piece in pieces(plan, rows, limits, meta)? {
        out.extend_from_slice(piece.as_bytes());
        if out.len() as i64 > cap {
            return Err(too_many_bytes());
        }
    }
    Ok(out)
}
