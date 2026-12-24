// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LOADER AN OPERATOR RUNS (`risk/risk_install.ts`), as
//! `sts-runtime risk-install --manifest … --accept-terms …`.
//!
//! It reads a manifest, fetches or opens each dataset it names, and loads it
//! into the deployment's own database, which it reaches as the service does:
//! the same settings, the same secrets, the same certificate checks. Nothing
//! of the service is started. A provider's data is loaded only where that
//! provider was named to `--accept-terms`, and who accepted which text is
//! recorded first.
//!
//! Every address is the operator's, from the manifest: https only, each hop
//! of a redirect vetted as any other dial is, and nothing kept past the cap.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_crypto::content_hash::sha256_hex;
use sts_risk::catalogue::{dataset, format};
use sts_risk::import::{Content, Import};
use sts_risk::properties::{
    DOWNLOAD_IDLE_MS, MAX_DOWNLOAD_BYTES, MAX_REDIRECTS, MAX_TERMS_PAGE_BYTES,
};
use sts_risk::terms::{provider, Accepting};

use super::Risk;
use crate::outbound::{Fetch, Keep, OutboundDoor};
use crate::stack::Stack;

/// The first word of the command.
pub const COMMAND: &str = "risk-install";
const TERMS_LOG: &str = "risk-terms-acceptance.log";
const USAGE: &str = "usage: sts-runtime risk-install --manifest \
    <datasets.json> --accept-terms <provider,...> [--operator <name>] \
    [--terms-log <file>] [--check-terms] [--dry-run]";

fn out(text: &str) {
    let wrote = writeln!(std::io::stdout(), "risk_install: {text}");
    if let Err(e) = wrote {
        tracing::debug!("risk_install: a line was not written: {e}");
    }
}

fn err(text: &str) {
    let wrote = writeln!(std::io::stderr(), "{text}");
    if let Err(e) = wrote {
        tracing::debug!("risk_install: a line was not written: {e}");
    }
}

/// An entry could not be loaded: its code, and why.
fn failed(why: &str) {
    err(&format!("{}risk_install: {why}", tag(codes::STS_RISK_0012)));
}

/// What was asked for (`optionsOf()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub manifest: String,
    pub accepted: Vec<String>,
    pub dry_run: bool,
    pub operator: String,
    pub terms_log: String,
    pub check_terms: bool,
}

impl Options {
    /// The words after the command, or why they are not one.
    #[tracing::instrument(level = "debug")]
    pub fn of(words: &[String]) -> Result<Options, String> {
        let mut made = Options {
            terms_log: TERMS_LOG.to_string(),
            ..Options::default()
        };
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let mut value = || words.next().cloned().unwrap_or_default();
            match word.as_str() {
                "--manifest" => made.manifest = value(),
                "--accept-terms" => {
                    let named = value();
                    let named = named.split(',').map(str::trim);
                    made.accepted = named
                        .filter(|id| !id.is_empty())
                        .map(str::to_string)
                        .collect();
                }
                "--dry-run" => made.dry_run = true,
                "--operator" => made.operator = value(),
                "--terms-log" => made.terms_log = value(),
                "--check-terms" => made.check_terms = true,
                other => {
                    return Err(format!(
                        "risk_install: unknown argument {other}"
                    ))
                }
            }
        }
        if made.manifest.is_empty() {
            return Err(USAGE.to_string());
        }
        if made.terms_log.is_empty() {
            made.terms_log = TERMS_LOG.to_string();
        }
        Ok(made)
    }
}

/// A directory of this run's own, gone with it.
struct Work(PathBuf);

impl Work {
    fn new() -> Result<Work, String> {
        let drawn = sts_crypto::random::random_bytes(12);
        let name = sts_crypto::b64::encode(&drawn.map_err(|e| e.to_string())?);
        let at = std::env::temp_dir().join(format!("sts-risk-install-{name}"));
        // It must not be there: `create_dir`, and nobody else may read it.
        let made = std::fs::DirBuilder::new().mode(0o700).create(&at);
        made.map_err(|e| format!("{} was not made: {e}", at.display()))?;
        Ok(Work(at))
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!(
                "risk_install: {} was not removed: {e}",
                self.0.display()
            );
        }
    }
}

/// `os.userInfo().username`, and the machine's name.
fn whoever_runs_it() -> String {
    let host = super::machine_name();
    let uid = std::fs::metadata("/proc/self").map(|m| m.uid());
    let uid = uid.map(|n| n.to_string()).unwrap_or_default();
    let known = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let name = known.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        (parts.nth(1) == Some(uid.as_str())).then(|| name.to_string())
    });
    format!("{}@{host}", name.unwrap_or(uid))
}

/// `Date.parse()`, else a number of milliseconds; 0 for neither.
fn published(said: &str) -> i64 {
    let at = sts_credentials::webauthn::metadata::date_parse(said);
    if at.is_finite() {
        return at as i64;
    }
    said.trim().parse().unwrap_or(0)
}

fn text(of: &Json, name: &str) -> String {
    match &of[name] {
        Json::String(text) => text.clone(),
        Json::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

/// The settings it runs with. A database named by `STS_DATABASE_URL` alone
/// is PostgreSQL, whatever `persistence.mode` says, as in Node.
#[tracing::instrument(level = "debug", skip_all)]
pub fn settings_for(
    operator: Json,
    mut env: std::collections::HashMap<String, String>,
) -> Result<Settings, String> {
    let settings = Settings::new(operator.clone(), env.clone());
    let mode = settings.value_of("persistence.mode").as_str().to_string();
    if ["postgres", "mariadb"].contains(&mode.as_str()) {
        return Ok(settings);
    }
    if env.get("STS_DATABASE_URL").is_none_or(String::is_empty) {
        return Err(format!(
            "{}risk_install: no database is named: STS_DATABASE_URL is not \
             set and persistence.mode is \"{mode}\", neither \"postgres\" \
             nor \"mariadb\". The datasets are pulled into the deployment's \
             database; run this where the service's own settings name it \
             (in a container of the service's image), or set \
             STS_DATABASE_URL.",
            tag(codes::STS_RISK_0012)
        ));
    }
    env.insert("STS_PERSISTENCE_MODE".to_string(), "postgres".to_string());
    Ok(Settings::new(operator, env))
}

/// One run.
struct Run<'a> {
    options: &'a Options,
    /// None in a dry run, which opens no database.
    risk: Option<&'a Arc<Risk>>,
    outbound: Option<&'a Arc<OutboundDoor>>,
    work: &'a Path,
}

/// The loader. It answers the process's exit status.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn run(
    settings: impl FnOnce() -> Result<Settings, String>,
    options: &Options,
) -> i32 {
    match attempt(settings, options).await {
        Ok(0) => 0,
        Ok(_) => 1,
        Err(why) => {
            err(&why);
            1
        }
    }
}

async fn attempt(
    settings: impl FnOnce() -> Result<Settings, String>,
    options: &Options,
) -> Result<usize, String> {
    let coded = |why: String| {
        format!("{}risk_install: {why}", tag(codes::STS_RISK_0012))
    };
    let manifest = std::fs::read_to_string(&options.manifest)
        .map_err(|e| coded(format!("{}: {e}", options.manifest)))?;
    let manifest: Json = serde_json::from_str(&manifest)
        .map_err(|e| coded(format!("{}: {e}", options.manifest)))?;
    let entries = manifest["datasets"].as_array().cloned().unwrap_or_default();
    let stack = if options.dry_run {
        None
    } else {
        Some(connected(settings()?).await?)
    };
    let work = Work::new().map_err(coded)?;
    let run = Run {
        options,
        risk: stack.as_ref().map(|s| &s.risk),
        outbound: stack.as_ref().map(|s| &s.trust.outbound),
        work: &work.0,
    };
    let mut failures = run.accept_named().await;
    for entry in &entries {
        if !run.one(entry).await {
            failures += 1;
        }
    }
    Ok(failures)
}

/// The service as it is built and not started, its database answering.
async fn connected(settings: Settings) -> Result<Stack, String> {
    let refused = |why: String| {
        format!(
            "{}risk_install: the database connection could not be made the \
             way the service makes it: {why}",
            tag(codes::STS_RISK_0040)
        )
    };
    let stack = Stack::build(Arc::new(settings)).map_err(refused)?;
    let asked = stack.risk.datasets.actives().await;
    asked.map_err(|no| refused(no.why))?;
    Ok(stack)
}

impl Run<'_> {
    /// `acceptNamed()`: the terms named are accepted, and each acceptance is
    /// recorded in the database and in the operator's own file. It answers
    /// how many were not.
    async fn accept_named(&self) -> usize {
        let mut refused = 0;
        for id in &self.options.accepted {
            let Some(of) = provider(id).filter(|p| p.needs_acceptance()) else {
                continue;
            };
            let by = match self.options.operator.as_str() {
                "" => whoever_runs_it(),
                named => named.to_string(),
            };
            let Some(risk) = self.risk else {
                out(&format!(
                    "would record {by}'s acceptance of {}'s terms.",
                    of.title
                ));
                continue;
            };
            let page_digest =
                if self.options.check_terms && !of.terms_url.is_empty() {
                    self.page_digest(risk, id, of.title, of.terms_url).await
                } else {
                    String::new()
                };
            let made = risk
                .datasets
                .terms
                .accept(&Accepting {
                    provider: id.clone(),
                    by: by.clone(),
                    via: "the install-time loader".to_string(),
                    page_digest: page_digest.clone(),
                })
                .await;
            let (row, _) = match made {
                Ok(made) => made,
                Err(no) => {
                    err(&format!("{}risk_install: {}", tag(no.code), no.why));
                    refused += 1;
                    continue;
                }
            };
            let line = json!({
                "at": instant(row.accepted_at), "provider": id,
                "acceptedBy": by, "deployment": row.deployment,
                "termsDigest": row.terms_digest, "pageDigest": page_digest,
                "terms": row.terms_text
            });
            if let Err(e) = append(&self.options.terms_log, &line) {
                err(&format!(
                    "risk_install: the terms log {} could not be written \
                     ({e}); the acceptance is recorded in the database.",
                    self.options.terms_log
                ));
            }
            out(&format!("{by} accepted the terms of {}.", of.title));
        }
        refused
    }

    /// The digest of the provider's own page, said where it is not the one
    /// accepted before; empty where the page cannot be read.
    async fn page_digest(
        &self,
        risk: &Risk,
        id: &str,
        title: &str,
        url: &str,
    ) -> String {
        let page = match self.fetch(url, 1, Keep::Memory).await {
            Ok(page) => page,
            Err(why) => {
                err(&format!(
                    "risk_install: {title}'s terms page could not be fetched \
                     ({why}); the acceptance is recorded without its digest."
                ));
                return String::new();
            }
        };
        let digest = sha256_hex(String::from_utf8_lossy(&page).as_bytes());
        let known = risk.datasets.terms.status().await;
        let (_, all) = known.unwrap_or_else(|no| {
            tracing::warn!("risk_install: {}", no.why);
            (Json::Null, Json::Null)
        });
        let mut all = all.as_array().into_iter().flatten();
        let earlier = all
            .find(|a| a["provider"] == id && !text(a, "pageDigest").is_empty());
        if let Some(earlier) = earlier.filter(|a| a["pageDigest"] != digest) {
            err(&format!(
                "{}risk_install: {title}'s terms page ({url}) has changed \
                 since it was last accepted ({} by {}). Read it before \
                 relying on this acceptance.",
                tag(codes::STS_RISK_0015),
                instant(earlier["acceptedAt"].as_i64().unwrap_or(0)),
                text(earlier, "acceptedBy")
            ));
        }
        digest
    }

    /// One entry of the manifest; false where it was not loaded.
    async fn one(&self, entry: &Json) -> bool {
        let id = text(entry, "dataset");
        let of = dataset(&id);
        let say = |said: &str| out(&format!("{id}: {said}"));
        let realm = text(entry, "realm");
        if !["", "default"].contains(&realm.as_str()) {
            say(&format!(
                "a list for realm \"{realm}\" is imported through Monitoring \
                 → Risk or the API, where the realm is known to exist; \
                 skipped."
            ));
            return false;
        }
        let kind = text(entry, "format");
        let from = [
            text(entry, "provider"),
            of.map_or(String::new(), |d| d.provider.to_string()),
            format(&kind).map_or(String::new(), |f| f.provider.to_string()),
        ];
        let from = from.into_iter().find(|id| !id.is_empty());
        let from = from.unwrap_or_default();
        let Some(who) = provider(&from) else {
            say(&format!("no provider \"{from}\" is known; skipped."));
            return false;
        };
        if !self.options.accepted.contains(&from) {
            let url = match who.url {
                "" => String::new(),
                url => format!(" {url}"),
            };
            failed(&format!(
                "{id} is {}'s data, and its terms were not accepted \
                 (--accept-terms {from}). {}{url}",
                who.title, who.terms
            ));
            return false;
        }
        let (file, url) = (text(entry, "file"), text(entry, "url"));
        let source = if url.is_empty() { &file } else { &url };
        let Some(risk) = self.risk else {
            say(&format!(
                "would import {source} as {kind} under {}'s terms.",
                who.title
            ));
            return true;
        };
        let path = if file.is_empty() && !url.is_empty() {
            let named =
                |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
            let name: String =
                id.chars().map(|c| if named(c) { c } else { '_' }).collect();
            // Under a word of its own: an id may be nothing but dots.
            let at = self.work.join(format!("dataset-{name}"));
            say(&format!("downloading {url}"));
            let got = self.fetch(&url, MAX_REDIRECTS, Keep::File(&at)).await;
            if let Err(why) = got {
                failed(&format!("{id} could not be fetched: {why}"));
                return false;
            }
            at
        } else {
            PathBuf::from(&file)
        };
        let content = Content::File { path, sha256: None };
        let mut load = Import::new(&id, &kind, content);
        if of.is_some_and(|d| d.per_realm) {
            load.realm = "default".to_string();
        }
        load.version = text(entry, "version");
        load.published_at = published(&text(entry, "publishedAt"));
        load.provider = from;
        load.sha256 = text(entry, "sha256");
        load.source = "install".to_string();
        load.source_uri = source.clone();
        load.actor = "the install-time loader".to_string();
        match risk.datasets.import(load).await {
            Ok(done) => {
                say(&done.message);
                true
            }
            Err(no) => {
                say(&format!("REFUSED: {}", no.why));
                false
            }
        }
    }

    /// `download()` and `fetchText()`: https, `hops` redirects at most.
    async fn fetch(
        &self,
        url: &str,
        hops: u32,
        into: Keep<'_>,
    ) -> Result<Vec<u8>, String> {
        let Some(outbound) = self.outbound else {
            return Err("a dry run dials nobody".to_string());
        };
        let cap = match into {
            Keep::Memory => MAX_TERMS_PAGE_BYTES,
            Keep::File(_) => MAX_DOWNLOAD_BYTES,
        };
        let mut at = url.to_string();
        for left in (0..=hops).rev() {
            let got = Box::pin(outbound.fetch(Fetch {
                url: &at,
                agent: "risk-install",
                idle: Duration::from_millis(DOWNLOAD_IDLE_MS),
                cap,
                into,
            }))
            .await
            .map_err(|no| no.why)?;
            let to = got.header("location");
            if !(300..400).contains(&got.status) || to.is_empty() {
                return match got.status {
                    200 => Ok(got.body),
                    status => Err(format!("{at} answered {status}")),
                };
            }
            if left == 0 {
                return Err(format!("too many redirects from {at}"));
            }
            let next = url::Url::parse(&at).and_then(|from| from.join(to));
            at = next.map_err(|e| format!("{at} redirects to {e}"))?.into();
        }
        Err(format!("too many redirects from {url}"))
    }
}

fn instant(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

fn append(path: &str, line: &Json) -> std::io::Result<()> {
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    // One write: two loaders' lines do not run into each other.
    log.write_all(format!("{line}\n").as_bytes())
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
