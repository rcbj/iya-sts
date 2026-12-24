// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The constants of the reports (`report/properties.ts`). None is a
//! setting: those are [`crate::limits`].

/// A PDF page, in points, and its margin.
pub const PAGE_W: i64 = 612;
pub const PAGE_H: i64 = 792;
pub const MARGIN: i64 = 36;
/// The height of one drawn line of the table.
pub const ROW_H: i64 = 14;
/// Lines of table data on a page (#993).
pub const LINES_PER_PAGE: usize = 40;
/// The most characters a PDF cell draws; past it the value is cut.
pub const CELL_BYTES: usize = 256;
/// Helvetica's average advance, as a fraction of the size.
pub const AVERAGE_ADVANCE: f64 = 0.5;
/// How deep a filter may nest.
pub const WHERE_DEPTH: usize = 8;
/// The longest timestamp a filter may name.
pub const STAMP_CAP: usize = 40;
/// Schedules on a page, and the most that may be asked for.
pub const SCHEDULES_PER: i64 = 20;
pub const SCHEDULES_PER_MAX: i64 = 100;
/// The jobs a schedule is drawn with.
pub const SCHEDULE_JOBS_SHOWN: usize = 5;
pub const SIGNALS_PER_PAGE: i64 = 20;
/// Definitions or jobs on a page, and the most that may be asked for.
pub const LIST_PER: i64 = 50;
pub const LIST_PER_MAX: i64 = 200;
/// How many entries of a source are read at a time.
pub const PAGE: usize = 150;
/// How long a reporting node's stamp says it is alive.
pub const STAMP_MS: i64 = 60_000;
/// How many indexed questions one filter may become.
pub const INDEX_LOOKUP_CAP: usize = 16;
/// The shortest substring an index is asked.
pub const NEEDLE_MIN: usize = 3;
/// How many entries one indexed question may answer.
pub const CANDIDATE_CAP: usize = 1000;
pub const GROUP_MEMBERS_MAX: usize = 50_000;
/// Groups on a page of the share pane.
pub const GROUP_PAGE: usize = 5;
/// One stored piece of a result.
pub const PIECE_BYTES: usize = 1024 * 1024;
/// How long past `report.asyncMaxMs` a build file is left alone.
pub const STALE_GRACE_MS: i64 = 15 * 60 * 1000;
