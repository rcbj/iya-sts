// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The family's fixed numbers (`risk/properties.ts`). None is a setting.

pub const BATCH_ROWS: usize = 5000;
pub const DELETE_BATCH: i64 = 20_000;
pub const MAX_CACHED_LOOKUPS: usize = 10_000;
pub const MDS_OVERDUE_EVERY_MS: i64 = 60 * 60 * 1000;
pub const RETENTION_EVERY_MS: i64 = 60 * 60 * 1000;
pub const VERSION_MAX: usize = 200;
pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;
pub const HOUR_MS: i64 = 60 * 60 * 1000;
pub const MINUTE_MS: i64 = 60 * 1000;
/// What a compressed file may always expand to, however small it is.
pub const RATIO_FLOOR_BYTES: u64 = 16 * 1024 * 1024;
/// The longest line of a dataset read as a row; Node has no such bound.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// How many entries of an archive are looked at.
pub const MAX_ZIP_ENTRIES: usize = 1000;
pub const MAX_ZIP_DIRECTORY: u64 = 16 * 1024 * 1024;
/// A realm's count of people is kept only from here on: a smaller realm's
/// moves the score with every newcomer, and counting it is cheap.
pub const POPULATION_KEPT_FROM: i64 = 1000;
pub const DURATIONS_KEPT: usize = 1000;
pub const MIN_ANSWERS_PER_SIGNAL: i64 = 20;
pub const MIN_ASSESSMENTS_FOR_THRESHOLDS: i64 = 100;
pub const PENDING_TLS_KEPT: usize = 10_000;
pub const TLS_LEARNED_MS: i64 = 10 * MINUTE_MS;
pub const PURGE_BATCH: i64 = 20_000;
/// What an upload leaves free on the disk it is written to
/// (`StagingDirectory.RESERVE_BYTES`).
pub const UPLOAD_RESERVE_BYTES: u64 = 16 * 1024 * 1024;
/// How long an upload may send nothing before it has ended; Node has the
/// request's own time limit alone.
pub const UPLOAD_IDLE_S: u64 = 60;
/// The loader an operator runs: how long a download may send nothing, how
/// large it may be, how often it may be sent elsewhere, and how much of a
/// provider's terms page is read.
pub const DOWNLOAD_IDLE_MS: u64 = 60_000;
pub const MAX_DOWNLOAD_BYTES: usize = 4 * 1024 * 1024 * 1024;
pub const MAX_REDIRECTS: u32 = 3;
pub const MAX_TERMS_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// How often the reactions still owed are looked for: this soon while they
/// are being answered, twice as long after each look that answered none, up
/// to the second, and the third while none is owed. Whoever finds one owed
/// asks for a look at once.
pub const OWED_FIRST_MS: i64 = MINUTE_MS;
pub const OWED_SLOW_MS: i64 = 8 * MINUTE_MS;
pub const OWED_REST_MS: i64 = 15 * MINUTE_MS;
pub const OWED_PAGE: i64 = 200;

/// How long a change is left to whoever made it, who answers it at once.
pub const OWED_FIRST_ATTEMPT_MS: i64 = 10 * 1000;
