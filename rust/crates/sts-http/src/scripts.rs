// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A page's scripts named by their hash and a nonce, never by `'self'`
//! (ASVS 5.0.0 3.4.3, #2402) — a port of `common/script_integrity.ts`,
//! whose header argues why both, and why `'self'` is not the fallback.
//!
//! **THE POLICY IS BUILT FROM WHAT THE CODE DREW, NEVER FROM THE OUTPUT.**
//! A page carries a caller's values (a `RelayState`, a `state`), so a
//! policy read off the document would let one escaping slip authorise
//! markup carrying a nonce or a hash of its own. A tag is drawn through a
//! [`ScriptSet`], and [`ScriptSet::sources`] is the directive. Node hands
//! the set beside the document; here a drawn shell HOLDS its set
//! ([`crate::shell::Shell`]), so a caller cannot send one without the
//! other and Node's STS-CORE-0186 cannot happen.
//!
//! **THE BYTES ARE THE ROUTE'S OWN**: a surface registers the loader its
//! script route serves from. A script with no registered bytes is drawn
//! with the nonce alone and logged once under STS-CORE-0185.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use axum::body::Bytes;
use base64::Engine;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::jws_alg::Hash;

/// `CommonProperties.NONCE_BITS`.
const NONCE_BITS: u32 = 128;

/// Reads the bytes a script's route sends.
pub type Loader = Arc<dyn Fn() -> Option<Bytes> + Send + Sync>;

/// The Subresource Integrity value of some bytes.
// A hot path when a page draws a constant script; no span.
pub fn integrity_of(bytes: &[u8]) -> String {
    format!(
        "sha384-{}",
        base64::engine::general_purpose::STANDARD
            .encode(Hash::Sha384.digest(bytes))
    )
}

/// The only shape an integrity value can have; anything else handed to
/// [`ScriptSet::tag`] is neither drawn nor admitted.
fn usable(integrity: &str) -> bool {
    integrity.strip_prefix("sha384-").is_some_and(|b64| {
        let body = b64.trim_end_matches('=');
        !body.is_empty()
            && b64.len() - body.len() <= 2
            && body
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// The scripts one response draws: its nonce, and the integrity value of
/// every tag drawn through it.
#[derive(Clone, Debug)]
pub struct ScriptSet {
    nonce: String,
    hashes: Vec<String>,
    drawn: bool,
}

impl ScriptSet {
    /// A set with a fresh nonce. With no randomness to be had the nonce is
    /// empty and names nothing: the hashes alone admit the scripts.
    #[tracing::instrument(level = "debug")]
    pub fn new() -> ScriptSet {
        let nonce = sts_crypto::random::random_token(Some(NONCE_BITS))
            .unwrap_or_else(|e| {
                tracing::error!("script integrity: no nonce: {}", e);
                String::new()
            });
        ScriptSet {
            nonce,
            hashes: Vec::new(),
            drawn: false,
        }
    }

    /// A script tag carrying its integrity value and this response's
    /// nonce. `src` is already escaped; an `integrity` of `""` draws none.
    // A hot path: every scripted page; no span.
    pub fn tag(&mut self, src: &str, integrity: &str, defer: bool) -> String {
        self.drawn = true;
        let mut out = format!(
            "<script src=\"{}\"{}",
            src,
            if defer { " defer" } else { "" }
        );
        if usable(integrity) {
            if !self.hashes.iter().any(|h| h == integrity) {
                self.hashes.push(integrity.to_string());
            }
            out.push_str(&format!(" integrity=\"{}\"", integrity));
        }
        if !self.nonce.is_empty() {
            out.push_str(&format!(" nonce=\"{}\"", self.nonce));
        }
        out.push_str("></script>");
        out
    }

    /// The `script-src` for the tags drawn: the nonce, then each hash once;
    /// `'none'` where nothing was drawn.
    // A hot path: every scripted page; no span.
    pub fn sources(&self) -> String {
        let mut out = Vec::new();
        if self.drawn && !self.nonce.is_empty() {
            out.push(format!("'nonce-{}'", self.nonce));
        }
        out.extend(self.hashes.iter().map(|h| format!("'{}'", h)));
        if out.is_empty() {
            return "'none'".to_string();
        }
        out.join(" ")
    }
}

impl Default for ScriptSet {
    fn default() -> ScriptSet {
        ScriptSet::new()
    }
}

struct Registered {
    loader: Loader,
    /// Computed once: what a route serves is fixed for the process's life
    /// (a new build is a new image).
    integrity: OnceLock<String>,
}

/// Where the bytes each script path serves come from
/// (`ScriptIntegrity.register()`, `forPath()`).
#[derive(Default)]
pub struct ScriptBytes {
    loaders: RwLock<HashMap<String, Arc<Registered>>>,
    reported: Mutex<HashSet<String>>,
}

impl ScriptBytes {
    /// Records where the bytes a script path serves come from.
    #[tracing::instrument(level = "debug", skip(self, loader))]
    pub fn register(&self, path: &str, loader: Loader) {
        self.loaders
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                path.to_string(),
                Arc::new(Registered {
                    loader,
                    integrity: OnceLock::new(),
                }),
            );
    }

    /// The integrity value of the bytes a path serves, or `""`, said once,
    /// where nothing is registered for it.
    // A hot path: once per script tag drawn; no span.
    pub fn for_path(&self, path: &str) -> String {
        let path = path.split('?').next().unwrap_or("");
        let held = self
            .loaders
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .cloned();
        if let Some(one) = held {
            if let Some(known) = one.integrity.get() {
                return known.clone();
            }
            if let Some(bytes) = (one.loader)() {
                return one
                    .integrity
                    .get_or_init(|| integrity_of(&bytes))
                    .clone();
            }
        }
        let first = self
            .reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_string());
        if first {
            tracing::error!(
                "{}script integrity: no bytes are registered for {}, so its \
                 tag carries a nonce and no integrity value.",
                tag(codes::STS_CORE_0185),
                path
            );
        }
        String::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test
    use super::*;

    #[test]
    fn only_what_was_drawn_is_admitted() {
        let mut set = ScriptSet::new();
        assert_eq!(set.sources(), "'none'");
        let hash = integrity_of(b"alert(1)");
        let one = set.tag("/a.js", &hash, true);
        assert!(one.starts_with("<script src=\"/a.js\" defer integrity="));
        // A value of another shape is neither drawn nor admitted.
        let two = set.tag("/b.js", "x' 'unsafe-inline", false);
        assert!(!two.contains("integrity"));
        set.tag("/a.js", &hash, false);
        assert_eq!(set.sources(), format!("'nonce-{}' '{}'", set.nonce, hash));
    }

    #[test]
    fn a_path_nobody_registered_has_no_hash() {
        let bytes = ScriptBytes::default();
        bytes.register("/a.js", Arc::new(|| Some(Bytes::from_static(b"a"))));
        assert_eq!(bytes.for_path("/a.js?v=1"), integrity_of(b"a"));
        assert_eq!(bytes.for_path("/b.js"), "");
    }
}
