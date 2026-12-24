// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/page_pointer.ts`: the opaque `next` / `from` of a paged
//! federation listing — the first Entity Identifier of the next page, under
//! a MAC keyed by a secret every node shares, bound to the realm and to the
//! endpoint.

use sts_crypto::b64;
use sts_crypto::error::{CryptoError, CryptoResult};
use sts_crypto::secrets::{constant_time_equals, derive_shared_credential};

/// The cluster secret's name.
pub const SECRET: &str = "oidfed-page";
const LABEL: &str = "oidfed-page-pointer";
const LONGEST: usize = 4096;

/// Whose pointer it is.
#[derive(Clone, Copy, Debug)]
pub struct Listing<'a> {
    /// The one a pointer is made with first; each is a pointer's proof.
    pub secrets: &'a [String],
    pub realm: &'a str,
    pub endpoint: &'a str,
}

/// One page, and the pointer to the rest.
#[derive(Clone, Debug, PartialEq)]
pub struct Page<'a, T> {
    pub items: &'a [T],
    pub next: Option<String>,
}

impl Listing<'_> {
    fn mac(&self, secret: &str, key: &str) -> CryptoResult<String> {
        derive_shared_credential(
            secret,
            LABEL,
            &[self.realm, self.endpoint, key],
        )
    }

    /// The pointer to the page that starts at an entity.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn encode(&self, key: &str) -> CryptoResult<String> {
        let secret = self.secrets.first().ok_or_else(|| {
            CryptoError::new("there is no secret to make a page pointer with")
        })?;
        let mac = self.mac(secret, key)?;
        Ok(format!("{}.{mac}", b64::encode(key.as_bytes())))
    }

    /// The entity a pointer names; `None` where this service did not make
    /// it for this realm and this endpoint.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decode(&self, pointer: &str) -> CryptoResult<Option<String>> {
        if pointer.encode_utf16().count() > LONGEST {
            return Ok(None);
        }
        let Some((name, mac)) = pointer.split_once('.') else {
            return Ok(None);
        };
        let plain = !name.is_empty()
            && !mac.contains('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !plain {
            return Ok(None);
        }
        let key =
            String::from_utf8_lossy(&b64::decode_as_node(name)).into_owned();
        if key.is_empty() {
            return Ok(None);
        }
        for secret in self.secrets {
            let ours = self.mac(secret, &key)?;
            if constant_time_equals(ours.as_bytes(), mac.as_bytes()) {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    /// One page of a list sorted by `key_of`: from the entity `from` names,
    /// at most `limit`. `None` for a pointer this service did not make.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn page<'t, T>(
        &self,
        items: &'t [T],
        key_of: impl Fn(&T) -> &str,
        from: &str,
        limit: usize,
    ) -> CryptoResult<Option<Page<'t, T>>> {
        let start = if from.is_empty() {
            0
        } else {
            let Some(key) = self.decode(from)? else {
                return Ok(None);
            };
            items
                .iter()
                .position(|one| order(key_of(one), &key).is_ge())
                .unwrap_or(items.len())
        };
        let rest = &items[start..];
        let next = match rest.get(limit) {
            Some(one) => Some(self.encode(key_of(one))?),
            None => None,
        };
        Ok(Some(Page {
            items: &rest[..limit.min(rest.len())],
            next,
        }))
    }
}

/// How JavaScript orders two strings, which is how the listings are sorted.
// A hot path, asked per comparison of a sort; no span.
pub fn order(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
