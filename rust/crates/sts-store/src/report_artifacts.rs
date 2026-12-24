// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FINISHED REPORT'S BYTES (`sts_report_artifacts` and
//! `sts_report_artifact_pieces`; `persistence/store_portable.js`, *REPORT
//! ARTIFACTS*), on both engines.
//!
//! **THE PIECES AND THE ROW THAT COUNTS THEM ARE ONE TRANSACTION**, so a
//! reader finds a whole report or none, and a writer that stopped half way
//! left nothing. It is fenced as every write of the store is.
//!
//! **NO STATEMENT HERE IS PART OF A UNIT OF WORK**: a report may be larger
//! than a unit should hold. It is written BEFORE the job's row says
//! `completed`, and nobody looks for an artifact of a job that does not say
//! so.
//!
//! The bytes are sealed by the caller; nothing here reads them.

use mysql_async::prelude::Queryable;

use crate::driver::{StoreFuture, StoreResult};
use crate::mariadb::MariadbDriver;
use crate::postgres::PostgresDriver;

/// What the columns hold, in characters (`WIDTH` of `store_portable.js`).
const REALM: usize = 64;
const JOB: usize = 255;

/// Which artifact.
#[derive(Clone, Copy, Debug)]
pub struct ArtifactKey<'a> {
    pub realm: &'a str,
    pub job: &'a str,
}

impl ArtifactKey<'_> {
    /// Refused rather than cut: a cut key would name another job's row.
    fn check(&self) -> StoreResult<()> {
        for (what, text, most) in
            [("realm", self.realm, REALM), ("job", self.job, JOB)]
        {
            if text.chars().count() > most {
                return Err(crate::StoreError::new(format!(
                    "a report's {what} is longer than its column"
                )));
            }
        }
        Ok(())
    }
}

/// An artifact's row. `bytes` is the report, or the marker that counts its
/// pieces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactRow {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub media_type: String,
    pub created_at: i64,
}

/// Where the pieces come from, in order: `None` after the last. Read once.
pub type NextPiece<'a> =
    Box<dyn FnMut() -> StoreResult<Option<Vec<u8>>> + Send + 'a>;

/// The artifacts of a store.
pub trait ReportArtifacts: Send + Sync {
    /// `putReportArtifactPieces()`: writes the pieces and the row, over
    /// whatever the key held. The row's bytes are `marker` and then the
    /// number of pieces, `:` and `size`. Answers how many pieces there are.
    fn put_pieces<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        row: ArtifactRow,
        size: u64,
        pieces: NextPiece<'a>,
    ) -> StoreFuture<'a, i32>;

    /// `getReportArtifact()`.
    fn row<'a>(
        &'a self,
        key: ArtifactKey<'a>,
    ) -> StoreFuture<'a, Option<ArtifactRow>>;

    /// `getReportArtifactPiece()`.
    fn piece<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        seq: i32,
    ) -> StoreFuture<'a, Option<Vec<u8>>>;

    /// `deleteReportArtifact()`: the pieces and the row together.
    fn remove<'a>(&'a self, key: ArtifactKey<'a>) -> StoreFuture<'a, ()>;
}

/// `<marker><count>:<size>`.
fn counted(marker: &[u8], count: i32, size: u64) -> Vec<u8> {
    let mut out = marker.to_vec();
    out.extend_from_slice(format!("{count}:{size}").as_bytes());
    out
}

const PG_ROW: &str = crate::columns!(
    POSTGRES,
    "sts_report_artifacts",
    bytes,
    sha256,
    media_type,
    created_at
);
const PG_ROW_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_report_artifacts",
    realm,
    job_id,
    bytes,
    sha256,
    media_type,
    created_at
);
const PG_PIECE_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_report_artifact_pieces",
    realm,
    job_id,
    seq,
    bytes
);
const MY_ROW: &str = crate::columns!(
    MARIADB,
    "sts_report_artifacts",
    bytes,
    sha256,
    media_type,
    created_at
);
const MY_ROW_WRITE: &str = crate::written!(
    MARIADB,
    "sts_report_artifacts",
    realm,
    job_id,
    bytes,
    sha256,
    media_type,
    created_at
);
const MY_PIECE_WRITE: &str = crate::written!(
    MARIADB,
    "sts_report_artifact_pieces",
    realm,
    job_id,
    seq,
    bytes
);
const PIECES: &str = "sts_report_artifact_pieces";
const ROWS: &str = "sts_report_artifacts";

impl ReportArtifacts for PostgresDriver {
    fn put_pieces<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        row: ArtifactRow,
        size: u64,
        mut pieces: NextPiece<'a>,
    ) -> StoreFuture<'a, i32> {
        use crate::postgres::err;
        Box::pin(async move {
            key.check()?;
            let mut client = self.client().await?;
            // Dropped before its commit, it is rolled back.
            let tx = client.transaction().await.map_err(err)?;
            self.check_origin_fence(&tx).await?;
            tx.execute(
                &format!(
                    "DELETE FROM {PIECES} WHERE realm = $1 AND job_id = $2"
                ),
                &[&key.realm, &key.job],
            )
            .await
            .map_err(err)?;
            let insert = tx
                .prepare(&format!(
                    "INSERT INTO {PIECES} ({PG_PIECE_WRITE}) \
                     VALUES ($1, $2, $3, $4)"
                ))
                .await
                .map_err(err)?;
            let mut seq = 0_i32;
            while let Some(piece) = pieces()? {
                tx.execute(&insert, &[&key.realm, &key.job, &seq, &piece])
                    .await
                    .map_err(err)?;
                seq += 1;
            }
            tx.execute(
                &format!(
                    "INSERT INTO {ROWS} ({PG_ROW_WRITE}) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (realm, job_id) DO UPDATE SET \
                     bytes = EXCLUDED.bytes, sha256 = EXCLUDED.sha256, \
                     media_type = EXCLUDED.media_type, \
                     created_at = EXCLUDED.created_at"
                ),
                &[
                    &key.realm,
                    &key.job,
                    &counted(&row.bytes, seq, size),
                    &row.sha256,
                    &row.media_type,
                    &row.created_at,
                ],
            )
            .await
            .map_err(err)?;
            tx.commit().await.map_err(err)?;
            Ok(seq)
        })
    }

    fn row<'a>(
        &'a self,
        key: ArtifactKey<'a>,
    ) -> StoreFuture<'a, Option<ArtifactRow>> {
        use crate::postgres::err;
        Box::pin(async move {
            let client = self.client().await?;
            let found = client
                .query_opt(
                    &format!(
                        "SELECT {PG_ROW} FROM {ROWS} \
                         WHERE realm = $1 AND job_id = $2"
                    ),
                    &[&key.realm, &key.job],
                )
                .await
                .map_err(err)?;
            Ok(found.map(|r| ArtifactRow {
                bytes: r.get("bytes"),
                sha256: r.get("sha256"),
                media_type: r.get("media_type"),
                created_at: r.get("created_at"),
            }))
        })
    }

    fn piece<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        seq: i32,
    ) -> StoreFuture<'a, Option<Vec<u8>>> {
        use crate::postgres::err;
        Box::pin(async move {
            let client = self.client().await?;
            let found = client
                .query_opt(
                    &format!(
                        "SELECT bytes FROM {PIECES} \
                         WHERE realm = $1 AND job_id = $2 AND seq = $3"
                    ),
                    &[&key.realm, &key.job, &seq],
                )
                .await
                .map_err(err)?;
            Ok(found.map(|r| r.get("bytes")))
        })
    }

    fn remove<'a>(&'a self, key: ArtifactKey<'a>) -> StoreFuture<'a, ()> {
        use crate::postgres::err;
        Box::pin(async move {
            let mut client = self.client().await?;
            let tx = client.transaction().await.map_err(err)?;
            self.check_origin_fence(&tx).await?;
            for table in [PIECES, ROWS] {
                tx.execute(
                    &format!(
                        "DELETE FROM {table} WHERE realm = $1 AND job_id = $2"
                    ),
                    &[&key.realm, &key.job],
                )
                .await
                .map_err(err)?;
            }
            tx.commit().await.map_err(err)
        })
    }
}

impl ReportArtifacts for MariadbDriver {
    fn put_pieces<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        row: ArtifactRow,
        size: u64,
        mut pieces: NextPiece<'a>,
    ) -> StoreFuture<'a, i32> {
        use crate::mariadb::err;
        Box::pin(async move {
            key.check()?;
            // Dropped before its commit, it is rolled back.
            let mut tx = self.fenced_transaction().await?;
            tx.exec_drop(
                format!("DELETE FROM {PIECES} WHERE realm = ? AND job_id = ?"),
                (key.realm, key.job),
            )
            .await
            .map_err(err)?;
            let insert = format!(
                "INSERT INTO {PIECES} ({MY_PIECE_WRITE}) VALUES (?, ?, ?, ?)"
            );
            let mut seq = 0_i32;
            while let Some(piece) = pieces()? {
                tx.exec_drop(insert.as_str(), (key.realm, key.job, seq, piece))
                    .await
                    .map_err(err)?;
                seq += 1;
            }
            tx.exec_drop(
                format!(
                    "INSERT INTO {ROWS} ({MY_ROW_WRITE}) \
                     VALUES (?, ?, ?, ?, ?, ?) \
                     ON DUPLICATE KEY UPDATE \
                     `bytes` = VALUES(`bytes`), \
                     `sha256` = VALUES(`sha256`), \
                     `media_type` = VALUES(`media_type`), \
                     `created_at` = VALUES(`created_at`)"
                ),
                (
                    key.realm,
                    key.job,
                    counted(&row.bytes, seq, size),
                    row.sha256,
                    row.media_type,
                    row.created_at,
                ),
            )
            .await
            .map_err(err)?;
            tx.commit().await.map_err(err)?;
            Ok(seq)
        })
    }

    fn row<'a>(
        &'a self,
        key: ArtifactKey<'a>,
    ) -> StoreFuture<'a, Option<ArtifactRow>> {
        use crate::mariadb::err;
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let found: Option<(Vec<u8>, String, String, i64)> = conn
                .exec_first(
                    format!(
                        "SELECT {MY_ROW} FROM {ROWS} \
                         WHERE realm = ? AND job_id = ?"
                    ),
                    (key.realm, key.job),
                )
                .await
                .map_err(err)?;
            Ok(found.map(|(bytes, sha256, media_type, created_at)| {
                ArtifactRow {
                    bytes,
                    sha256,
                    media_type,
                    created_at,
                }
            }))
        })
    }

    fn piece<'a>(
        &'a self,
        key: ArtifactKey<'a>,
        seq: i32,
    ) -> StoreFuture<'a, Option<Vec<u8>>> {
        use crate::mariadb::err;
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_first(
                format!(
                    "SELECT `bytes` FROM {PIECES} \
                     WHERE realm = ? AND job_id = ? AND seq = ?"
                ),
                (key.realm, key.job, seq),
            )
            .await
            .map_err(err)
        })
    }

    fn remove<'a>(&'a self, key: ArtifactKey<'a>) -> StoreFuture<'a, ()> {
        use crate::mariadb::err;
        Box::pin(async move {
            let mut tx = self.fenced_transaction().await?;
            for table in [PIECES, ROWS] {
                tx.exec_drop(
                    format!(
                        "DELETE FROM {table} WHERE realm = ? AND job_id = ?"
                    ),
                    (key.realm, key.job),
                )
                .await
                .map_err(err)?;
            }
            tx.commit().await.map_err(err)
        })
    }
}
