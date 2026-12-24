// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DATASET FILE, UPLOADED (`risk/risk_upload.ts`): the body of a request
//! written to `risk.uploadDirectory` as it arrives, and loaded from there.
//!
//! What a request meets, in this order: who may send it, which is the
//! caller's and is settled before this is asked; its type and its fields;
//! the length it declares and the room there is; whether the import may
//! begin; its person's and its realm's places ([`Quota`]); and only then a
//! byte of it is kept. **NOTHING HERE EXPANDS IT**: the import reads the
//! file through [`crate::expand`], which bounds what it becomes.
//!
//! The answer goes when the version is recorded as loading. The import runs
//! on, on a task of its own, and the file goes when it ends, however it
//! ends. What a stopped process leaves behind, [`Uploads::sweep`] removes.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_core::{realm, unit};
use sts_credentials::js;
use sts_credentials::webauthn::metadata::date_parse;
use sts_crypto::raw_sig::Sha256Digester;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

use crate::datasets::Datasets;
use crate::expand::Packing;
use crate::import::{Begun, Content, Import};
use crate::properties::{MINUTE_MS, UPLOAD_IDLE_S, UPLOAD_RESERVE_BYTES};
use crate::quota::{Lease, Quota};
use crate::refusal::Refusal;

/// What an upload may carry beside its file.
pub const FIELDS: [&str; 12] = [
    "dataset",
    "format",
    "realm",
    "version",
    "sha256",
    "publishedAt",
    "provider",
    "licence",
    "attribution",
    "activate",
    "acceptTerms",
    "overrideSignature",
];
/// Read before this door by something else (`cell_placement.ts`).
const ANSWERED_BEFORE: [&str; 1] = ["cell"];
/// The bodies taken. None decides how the file is read: its first bytes do.
pub const TYPES: [&str; 3] = [
    "application/octet-stream",
    "application/gzip",
    "application/zip",
];

/// Where one realm's reach ends (`scopeRefusal()`), asked of the import's
/// fields.
pub type Reach<'a> =
    &'a (dyn Fn(&Map<String, Json>) -> Option<(ErrorCode, String)> + Sync);

/// A request, as the door that took it hands it on.
pub struct Sent<'a> {
    pub content_type: &'a str,
    /// What the request declares; `None` for nothing.
    pub length: Option<u64>,
    /// A field given more than once is a list.
    pub query: &'a Map<String, Json>,
    /// Who sends it, and through what, for the audit log.
    pub actor: &'a str,
    pub source: &'a str,
    pub reach: Reach<'a>,
}

/// What the request is answered.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub code: Option<ErrorCode>,
    pub body: Json,
    /// The body may still be arriving: the connection is closed after this,
    /// so that nobody goes on sending what nobody reads.
    pub close: bool,
}

impl Answer {
    fn refused(status: u16, code: ErrorCode, why: impl Into<String>) -> Answer {
        let why: String = why.into();
        Answer {
            status,
            code: Some(code),
            body: json!({ "ok": false, "errors": [why] }),
            close: true,
        }
    }

    fn of(refusal: &Refusal) -> Answer {
        let mut body = json!({ "ok": false, "errors": [refusal.why] });
        for (name, value) in
            [("dataset", &refusal.dataset), ("version", &refusal.version)]
        {
            if !value.is_empty() {
                body[name] = json!(value);
            }
        }
        Answer {
            status: if refusal.fault { 503 } else { 400 },
            code: Some(refusal.code),
            body,
            close: true,
        }
    }

    /// The same, where the whole body has been read.
    fn read(mut self) -> Answer {
        self.close = false;
        self
    }
}

/// A file as it was stored.
struct Stored {
    bytes: u64,
    sha256: String,
}

/// The uploads of this process.
pub struct Uploads {
    settings: Arc<Settings>,
    datasets: Arc<Datasets>,
    quota: Quota,
    /// This process's mark on the files it writes.
    tag: String,
    /// The files being written or loaded, and the place each has.
    held: Mutex<HashMap<PathBuf, Lease>>,
}

fn now_ms() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

/// The directory, which nobody but the service's own account reads.
fn prepare(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(dir)?;
    rustix::fs::access(dir, rustix::fs::Access::WRITE_OK)
        .map_err(io::Error::from)
}

/// `freeBytes()`; `None` where the file system does not say.
fn free_bytes(dir: &Path) -> Option<u64> {
    let read = rustix::fs::statvfs(dir)
        .inspect_err(|e| tracing::debug!("risk: how full is unknown: {e}"))
        .ok()?;
    Some(read.f_bavail.saturating_mul(read.f_frsize))
}

/// The mark in the name of a file written here; `None` for another file.
fn mark_of(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("risk-upload-")?.strip_suffix(".part")?;
    let (mark, id) = rest.split_once('-')?;
    let marked = !mark.is_empty()
        && mark
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase());
    let named = id.len() == 36
        && id.bytes().all(|b| {
            b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
        });
    (marked && named).then_some(mark)
}

async fn remove(file: &Path) -> io::Result<()> {
    match tokio::fs::remove_file(file).await {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

impl Uploads {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        datasets: Arc<Datasets>,
        quota: Quota,
    ) -> Uploads {
        // The first process of every container has one number, and two may
        // share a volume.
        let started = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        Uploads {
            settings,
            datasets,
            quota,
            tag: format!("{}x{:x}", std::process::id(), started.as_nanos()),
            held: Mutex::default(),
        }
    }

    fn held(&self) -> MutexGuard<'_, HashMap<PathBuf, Lease>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `risk.uploadDirectory`; a relative one is of the directory the
    /// service was started in, as `persistence.dataDir` is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn directory(&self) -> PathBuf {
        let named = self.settings.value_of("risk.uploadDirectory");
        match named.as_str() {
            "" => PathBuf::from("./data/risk-uploads"),
            dir => PathBuf::from(dir),
        }
    }

    fn most(&self) -> u64 {
        let most = self.settings.value_of("risk.uploadMaxBytes").as_int();
        u64::try_from(most).unwrap_or(0)
    }

    /// The type and the fields, before anything else is looked at.
    fn unreadable(sent: &Sent<'_>) -> Option<Answer> {
        let essence = sent.content_type.split(';').next().unwrap_or("");
        let essence = essence.trim().to_ascii_lowercase();
        if !TYPES.contains(&essence.as_str()) {
            let named = match essence.as_str() {
                "" => "nothing",
                named => named,
            };
            return Some(Answer::refused(
                415,
                codes::STS_RISK_0031,
                format!(
                    "An upload's body is the file, sent as one of {} — not \
                     \"{named}\". Whether it is gzip, zip or plain text is \
                     read from its first bytes. Nothing was stored.",
                    TYPES.join(", ")
                ),
            ));
        }
        let unknown: Vec<&str> = sent
            .query
            .keys()
            .map(String::as_str)
            .filter(|k| !FIELDS.contains(k) && !ANSWERED_BEFORE.contains(k))
            .collect();
        let several = sent.query.iter().filter(|(_, v)| !v.is_string());
        let several: Vec<&str> = several.map(|(k, _)| k.as_str()).collect();
        let what = if !unknown.is_empty() {
            format!("Unknown parameter(s): {}.", unknown.join(", "))
        } else if !several.is_empty() {
            format!("Each parameter is given once: {}.", several.join(", "))
        } else {
            return None;
        };
        Some(Answer::refused(
            400,
            codes::STS_RISK_0031,
            format!(
                "{what} An upload takes {}. Nothing was stored.",
                FIELDS.join(", ")
            ),
        ))
    }

    /// The length, the directory and the room in it (`before()`).
    async fn no_room(&self, sent: &Sent<'_>) -> Option<Answer> {
        let most = self.most();
        if let Some(declared) = sent.length.filter(|n| *n > most) {
            return Some(Answer::refused(
                413,
                codes::STS_RISK_0028,
                format!(
                    "The upload declares {declared} bytes, and the most an \
                     upload may be is {most} (risk.uploadMaxBytes). Nothing \
                     was read."
                ),
            ));
        }
        let dir = self.directory();
        let looked = tokio::task::spawn_blocking(move || {
            prepare(&dir).map(|()| free_bytes(&dir))
        });
        let free = match looked.await {
            Ok(Ok(free)) => free,
            Ok(Err(e)) => return Some(self.unwritable(&e, "read")),
            Err(e) => {
                return Some(self.unwritable(&io::Error::other(e), "read"))
            }
        };
        let need = sent.length.unwrap_or(most);
        let need = need.saturating_add(UPLOAD_RESERVE_BYTES);
        // A file system that does not say how full it is: a disk that fills
        // is refused as the file is written.
        let free = free.filter(|free| *free < need)?;
        tracing::warn!(
            "{}risk: an upload was refused: its directory has {free} bytes \
             free and it needs {need}.",
            tag(codes::STS_RISK_0029)
        );
        let undeclared = if sent.length.is_some() {
            ""
        } else {
            " — it declared no length, so the most an upload may be \
             (risk.uploadMaxBytes) is what is kept free for it; send a \
             Content-Length"
        };
        Some(Answer::refused(
            507,
            codes::STS_RISK_0029,
            format!(
                "The upload directory has {free} bytes free and this upload \
                 needs {need}{undeclared}. Nothing was read."
            ),
        ))
    }

    fn unwritable(&self, e: &io::Error, what: &str) -> Answer {
        tracing::error!(
            "{}risk: the upload directory {} cannot be written: {e}",
            tag(codes::STS_RISK_0030),
            self.directory().display()
        );
        Answer::refused(
            500,
            codes::STS_RISK_0030,
            format!(
                "The upload directory (risk.uploadDirectory) cannot be \
                 written: {}. Nothing was {what}.",
                e.kind()
            ),
        )
    }

    /// The import the fields name (`importFields()`).
    fn import_of(sent: &Sent<'_>, content: Content) -> Import {
        let text = |name: &str| {
            js::string_or_empty(sent.query.get(name)).trim().to_string()
        };
        let on = |name: &str| ["true", "on"].contains(&text(name).as_str());
        let published = date_parse(&text("publishedAt"));
        Import {
            realm: text("realm"),
            version: text("version"),
            sha256: text("sha256").to_lowercase(),
            published_at: if published.is_finite() {
                published as i64
            } else {
                0
            },
            provider: text("provider"),
            licence: text("licence"),
            attribution: sent
                .query
                .contains_key("attribution")
                .then(|| text("attribution")),
            source: sent.source.to_string(),
            actor: sent.actor.to_string(),
            activate: text("activate") != "false",
            accept_terms: on("acceptTerms"),
            override_signature: on("overrideSignature"),
            // Whoever may upload may bring back what they removed.
            reload_deleted: true,
            ..Import::new(&text("dataset"), &text("format"), content)
        }
    }

    /// Whether the import may begin (`fieldsRefusal()`).
    async fn not_allowed(
        &self,
        sent: &Sent<'_>,
        file: &Path,
    ) -> Option<Answer> {
        let content = Content::File {
            path: file.to_path_buf(),
            sha256: None,
        };
        let import = Uploads::import_of(sent, content);
        if import.dataset.is_empty() || import.format.is_empty() {
            return Some(Answer::refused(
                400,
                codes::STS_RISK_0031,
                "An upload names its dataset and its format. Nothing was \
                 stored.",
            ));
        }
        let mut asked = sent.query.clone();
        asked.insert("action".into(), json!("import"));
        asked.insert("dataset".into(), json!(import.dataset));
        asked.insert("realm".into(), json!(import.realm));
        if let Some((code, why)) = (sent.reach)(&asked) {
            let why = format!("{why} Nothing was stored.");
            return Some(Answer::refused(403, code, why));
        }
        let refused = self.datasets.precheck(&import).await.err()?;
        Some(Answer::of(&refused))
    }

    /// Nothing here can ask a scanner, so where files are to be scanned
    /// none is taken.
    fn unscanned(&self) -> Option<Answer> {
        let on = self.settings.value_of("malwareScan.enabled").as_bool();
        on.then(|| {
            Answer::refused(
                503,
                codes::STS_CORE_0169,
                "This file could not be scanned just now. Try again later. \
                 Nothing was stored.",
            )
        })
    }

    /// `receiveRaw()`: the request's body is the file. It runs in the realm
    /// it is asked in, and to its end whoever goes away: the caller puts it
    /// on a task of its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn receive<S, B, E>(
        self: &Arc<Self>,
        sent: Sent<'_>,
        body: S,
    ) -> Answer
    where
        S: Stream<Item = Result<B, E>> + Send + Unpin,
        B: AsRef<[u8]> + Send,
        E: std::fmt::Display,
    {
        if let Some(refused) = Uploads::unreadable(&sent) {
            return refused;
        }
        if let Some(refused) = self.no_room(&sent).await {
            return refused;
        }
        let name = match sts_crypto::random::random_uuid() {
            Ok(id) => format!("risk-upload-{}-{id}.part", self.tag),
            Err(e) => {
                return self.unwritable(&io::Error::other(e), "stored");
            }
        };
        let file = self.directory().join(name);
        if let Some(refused) = self.not_allowed(&sent, &file).await {
            return refused;
        }
        if let Some(refused) = self.unscanned() {
            return refused;
        }
        let bytes = sent.length.unwrap_or_else(|| self.most());
        let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
        let here = realm::current_id();
        let place = self.quota.acquire(&here, sent.actor, bytes, now_ms());
        match place.await {
            Ok(lease) => self.held().insert(file.clone(), lease),
            Err(refused) => {
                return Answer {
                    status: if refused.fault { 503 } else { 429 },
                    ..Answer::of(&refused)
                };
            }
        };
        let stored = match self.store(&file, body).await {
            Ok(stored) if stored.bytes > 0 => stored,
            Ok(_) => {
                self.done_with(&file).await;
                let why = "The upload is empty. Nothing was stored.";
                return Answer::refused(400, codes::STS_RISK_0031, why).read();
            }
            Err(refused) => {
                self.done_with(&file).await;
                return refused;
            }
        };
        self.load(&sent, file, stored).await.read()
    }

    /// `store()`: the body written, counted and digested as it arrives.
    async fn store<S, B, E>(
        &self,
        file: &Path,
        mut body: S,
    ) -> Result<Stored, Answer>
    where
        S: Stream<Item = Result<B, E>> + Send + Unpin,
        B: AsRef<[u8]> + Send,
        E: std::fmt::Display,
    {
        let most = self.most();
        let failed = |e: io::Error| self.not_written(file, &e);
        let mut open = tokio::fs::OpenOptions::new();
        let open = open.write(true).create_new(true).mode(0o600);
        let mut out = open.open(file).await.map_err(failed)?;
        let undigested =
            |e: sts_crypto::error::CryptoError| failed(io::Error::other(e));
        let mut digest = Sha256Digester::new().map_err(undigested)?;
        let mut bytes = 0u64;
        let idle = Duration::from_secs(UPLOAD_IDLE_S);
        let cut_short = |why: String| {
            tracing::info!("risk: an upload ended before its body did: {why}");
            Answer::refused(
                400,
                codes::STS_RISK_0031,
                "The upload ended before its body did; nothing of it is \
                 kept.",
            )
        };
        loop {
            let next = tokio::time::timeout(idle, body.next()).await;
            let chunk = match next {
                Err(_) => {
                    return Err(cut_short(format!(
                        "nothing arrived for {UPLOAD_IDLE_S} seconds"
                    )));
                }
                Ok(None) => break,
                Ok(Some(Err(e))) => return Err(cut_short(e.to_string())),
                Ok(Some(Ok(chunk))) => chunk,
            };
            let chunk = chunk.as_ref();
            bytes = bytes.saturating_add(chunk.len() as u64);
            if bytes > most {
                return Err(Answer::refused(
                    413,
                    codes::STS_RISK_0028,
                    format!(
                        "The upload is larger than {most} bytes \
                         (risk.uploadMaxBytes); it was stopped there and \
                         nothing of it is kept."
                    ),
                ));
            }
            digest.update(chunk).map_err(undigested)?;
            out.write_all(chunk).await.map_err(failed)?;
        }
        out.flush().await.map_err(failed)?;
        Ok(Stored {
            bytes,
            sha256: digest.hex().map_err(undigested)?,
        })
    }

    fn not_written(&self, file: &Path, e: &io::Error) -> Answer {
        use io::ErrorKind::{QuotaExceeded, StorageFull};
        if matches!(e.kind(), StorageFull | QuotaExceeded) {
            tracing::warn!(
                "{}risk: the upload directory filled while an upload was \
                 written.",
                tag(codes::STS_RISK_0029)
            );
            return Answer::refused(
                507,
                codes::STS_RISK_0029,
                format!(
                    "The upload directory filled while the file was written \
                     ({}); nothing of it is kept.",
                    e.kind()
                ),
            );
        }
        tracing::error!(
            "{}risk: an upload could not be written to {}: {e}",
            tag(codes::STS_RISK_0030),
            file.display()
        );
        Answer::refused(
            500,
            codes::STS_RISK_0030,
            format!(
                "The upload could not be written: {}; nothing of it is kept.",
                e.kind()
            ),
        )
    }

    /// `importStored()`: answered when the version is recorded as loading,
    /// or with how the import ended if that is sooner.
    async fn load(
        self: &Arc<Self>,
        sent: &Sent<'_>,
        file: PathBuf,
        stored: Stored,
    ) -> Answer {
        let kind = match head_of(&file).await {
            Ok(head) => match Packing::of(&head) {
                Packing::Gzip => "gzip",
                Packing::Zip => "zip",
                Packing::Plain => "plain",
            },
            Err(e) => {
                tracing::debug!("risk: an upload's kind is unknown: {e}");
                "unknown"
            }
        };
        let content = Content::File {
            path: file.clone(),
            sha256: Some(stored.sha256),
        };
        let mut import = Uploads::import_of(sent, content);
        let (tell, begun) = oneshot::channel();
        import.begun = Some(tell);
        let named = import.dataset.clone();
        let of = self.clone();
        let here = realm::current();
        let why = "a dataset is loaded in steps of its own, whoever goes away";
        let work = unit::background(
            why,
            realm::run(here.clone(), async move {
                of.datasets.import(import).await
            }),
        );
        let of = self.clone();
        // The file outlives an import that panics by this alone.
        let ended = unit::background(
            why,
            realm::run(here, async move {
                let ended = work.await;
                of.done_with(&file).await;
                ended
            }),
        );
        if let Ok(what) = begun.await {
            return Uploads::begun(&what, stored.bytes, kind);
        }
        match ended.await {
            Ok(Ok(Ok(done))) => Answer {
                status: 200,
                code: None,
                body: done.to_json(),
                close: false,
            },
            Ok(Ok(Err(refused))) => Answer::of(&refused),
            Ok(Err(e)) | Err(e) => {
                tracing::error!(
                    "{}risk: an uploaded {named} failed to import: {e}",
                    tag(codes::STS_RISK_0037)
                );
                let why = "The import failed.";
                Answer::refused(500, codes::STS_RISK_0037, why)
            }
        }
    }

    fn begun(what: &Begun, bytes: u64, kind: &str) -> Answer {
        Answer {
            status: 202,
            code: None,
            close: false,
            body: json!({
                "ok": true, "state": "loading", "dataset": what.dataset,
                "realm": what.realm, "version": what.version,
                "sha256": what.sha256, "bytes": bytes, "kind": kind,
                "message": format!(
                    "Stored {bytes} bytes ({kind}) and began loading {} \
                     version {}. It shows as loading until it is active, or \
                     refused with its reason.",
                    what.dataset, what.version
                ),
            }),
        }
    }

    /// `release()`: a file nothing reads any more, and its place.
    async fn done_with(&self, file: &Path) {
        if let Err(e) = remove(file).await {
            tracing::warn!(
                "{}risk: an uploaded file could not be deleted after its \
                 import ({e}); the clean-up job will remove it.",
                tag(codes::STS_RISK_0036)
            );
        }
        let lease = self.held().remove(file);
        if let Some(lease) = lease {
            self.quota.release(&lease, None).await;
        }
    }

    /// `sweep()`: the files this process holds are kept fresh, and their
    /// places; what a stopped process left is removed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sweep(&self) -> Result<Json, String> {
        let dir = self.directory();
        let mut names = match tokio::fs::read_dir(&dir).await {
            Ok(names) => names,
            // Nobody has uploaded here.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(json!({ "held": 0, "removed": 0 }));
            }
            Err(e) => return Err(e.to_string()),
        };
        let stall = self.settings.value_of("risk.importStallMinutes").as_int();
        let stall_ms = stall.max(1) * MINUTE_MS;
        let (mut held, mut removed) = (0, 0);
        while let Some(entry) =
            names.next_entry().await.map_err(|e| e.to_string())?
        {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(mark) = mark_of(&name) else {
                continue;
            };
            let file = entry.path();
            let lease = self.held().get(&file).cloned();
            if let Some(lease) = lease {
                held += 1;
                self.keep(&file, &lease).await;
                continue;
            }
            // Written here and held no longer, or touched by nobody.
            let ours = mark == self.tag;
            if !ours && !untouched(&file, stall_ms).await {
                continue;
            }
            let why = if ours {
                "this process no longer holds"
            } else {
                "no live process has touched for risk.importStallMinutes"
            };
            match remove(&file).await {
                Ok(()) => {
                    removed += 1;
                    tracing::warn!(
                        "{}risk: removed the leftover upload {name}, which \
                         {why}.",
                        tag(codes::STS_RISK_0036)
                    );
                }
                Err(e) => tracing::warn!(
                    "{}risk: a leftover upload {name} could not be removed: \
                     {e}",
                    tag(codes::STS_RISK_0036)
                ),
            }
        }
        Ok(json!({ "held": held, "removed": removed }))
    }

    /// A file in use is touched, and its place carried forward. The import
    /// may end meanwhile, and has then given back only what it knew of.
    async fn keep(&self, file: &Path, lease: &Lease) {
        if let Err(e) = touch(file).await {
            tracing::debug!("risk: an upload was not touched: {e}");
        }
        let Some(renewed) = self.quota.renewed(lease, now_ms()).await else {
            return;
        };
        let still = match self.held().get_mut(file) {
            Some(place) => {
                *place = renewed.clone();
                true
            }
            None => false,
        };
        if !still {
            self.quota.release(&renewed, Some(lease)).await;
        }
    }
}

async fn head_of(file: &Path) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(4);
    let open = tokio::fs::File::open(file).await?;
    open.take(4).read_to_end(&mut head).await?;
    Ok(head)
}

async fn touch(file: &Path) -> io::Result<()> {
    let file = file.to_path_buf();
    let done = tokio::task::spawn_blocking(move || {
        let open = std::fs::OpenOptions::new().append(true).open(file)?;
        open.set_modified(std::time::SystemTime::now())
    });
    done.await.map_err(io::Error::other)?
}

/// Whether nobody has written a file for so long.
async fn untouched(file: &Path, for_ms: i64) -> bool {
    let modified = tokio::fs::metadata(file).await.and_then(|m| m.modified());
    let Ok(at) = modified else {
        // Gone already: another process's sweep, or its own import.
        return false;
    };
    at.elapsed().is_ok_and(|age| {
        i64::try_from(age.as_millis()).unwrap_or(i64::MAX) > for_ms
    })
}
