// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The way to an address a certificate names (`fetchBytes()`,
//! `fetchLdap()`, `vetRevocationHost()`, `revocationTls()`,
//! `pemFileOf()`): vetted, pinned to the address it was vetted to, bounded
//! in bytes and in time, and never redirected.
//!
//! The time limit is applied HERE as well as asked of the port, so that an
//! answer trickled one byte at a time cannot hold a request open.

use std::sync::Arc;

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::status::points::{is_http, is_ldap};
use sts_pki::status::Held;
use url::Url;

use super::ldap_url::{self, LdapUrl};
use super::question::Question;
use super::{policy, Revocation};
use crate::material::blocks_of;
use crate::ports::{
    HttpOutcome, HttpRequest, LdapOutcome, LdapRequest, TlsTrust,
};
use crate::{locked, Fault};

/// A PEM file a setting names, as it was read last.
#[derive(Debug, Default)]
pub(super) struct PemFile {
    pub file: String,
    pub modified_ms: i64,
    pub pems: Vec<String>,
    pub certs: Vec<Arc<Held>>,
}

/// What is asked for, beside the address.
pub(super) struct Wanted<'a> {
    pub accept: &'a str,
    pub body: Option<Vec<u8>>,
    pub content_type: &'a str,
}

/// What an LDAP address may be asked for.
pub(super) struct LdapWanted<'a> {
    pub allowed: &'a [&'a str],
    pub defaults: &'a [&'a str],
    pub what: &'a str,
}

/// `attributeBaseOf()`: a type without its options.
fn attribute_base(name: &str) -> String {
    name.split(';').next().unwrap_or("").trim().to_lowercase()
}

impl Revocation {
    /// `pemFileOf()`: read once, and again when the file changes. A file
    /// that cannot be read gives nothing, and says so.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pem_file(&self, setting: &str) -> Arc<PemFile> {
        let file = self.setting_text(setting);
        if file.is_empty() {
            return Arc::default();
        }
        let read = self.files.modified_ms(&file).and_then(|modified_ms| {
            let held = locked(&self.pem_files).get(setting).cloned();
            if let Some(held) =
                held.filter(|h| h.file == file && h.modified_ms == modified_ms)
            {
                self.pem_reads.note(true);
                return Ok(held);
            }
            self.pem_reads.note(false);
            let pems = blocks_of(&self.files.read(&file)?);
            let entry = Arc::new(PemFile {
                certs: pems.iter().filter_map(|p| Held::from_pem(p)).collect(),
                file: file.clone(),
                modified_ms,
                pems,
            });
            locked(&self.pem_files).insert(setting.to_string(), entry.clone());
            Ok(entry)
        });
        read.unwrap_or_else(|e| {
            let code = if setting == "pki.revocationLdapCaFile" {
                codes::STS_PKI_0128
            } else {
                codes::STS_PKI_0125
            };
            tracing::warn!(
                "{}revocation: {} \"{}\" could not be read: {}. Nothing is taken from it.",
                tag(code),
                setting,
                file,
                e.message()
            );
            Arc::default()
        })
    }

    /// `configuredCrlIssuers()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn configured_crl_issuers(
        &self,
    ) -> Result<Vec<Arc<Held>>, Fault> {
        if self
            .truststores
            .names_for("revocation-signer", None)?
            .assigned
        {
            let pems = self
                .truststores
                .configured_pems("revocation-signer", None)?;
            return Ok(pems
                .iter()
                .filter_map(|pem| Held::from_pem(pem))
                .collect());
        }
        Ok(self.pem_file("pki.revocationCrlIssuersFile").certs.clone())
    }

    /// `revocationTls()`: the truststores assigned to the destination, else
    /// the root store with the setting's file and the realm's own signer
    /// anchors.
    fn tls_trust(
        &self,
        use_case: &str,
        setting: &str,
    ) -> Result<TlsTrust, Fault> {
        let anchors = || {
            self.truststores
                .signers()
                .pems_for(None, "tls-server-outbound")
        };
        if self.truststores.names_for(use_case, None)?.assigned {
            let got = self.truststores.ca_for(use_case, None, &[])?;
            match got.problems.first() {
                None => {
                    let mut pems = got.pems;
                    if got.default_only
                        || got.names.iter().any(|n| n == "system")
                    {
                        pems.extend(anchors()?);
                    }
                    return Ok(TlsTrust {
                        system: got.default_only,
                        pems,
                    });
                }
                Some(problem) => tracing::warn!(
                    "{}revocation: {}. Nothing is taken from it.",
                    tag(codes::STS_PKI_0125),
                    problem.why
                ),
            }
        }
        let mut pems = self.pem_file(setting).pems.clone();
        pems.extend(anchors()?);
        Ok(TlsTrust { system: true, pems })
    }

    /// `version.userAgent('crl-fetch', …)`.
    fn user_agent(&self) -> String {
        if self.rules.mode.publishes_build_detail() {
            format!("sts/{} (crl-fetch)", self.version)
        } else {
            "sts (crl-fetch)".to_string()
        }
    }
}

impl Question<'_> {
    /// `admittedByChain()`: a name — never an address — the presented chain
    /// itself publishes its revocation information at.
    fn admitted_by_chain(&self, host: &str) -> bool {
        let name = host.to_lowercase();
        let name = name.strip_suffix('.').unwrap_or(&name);
        !name.is_empty()
            && !is_ip(name)
            && self.admitted.as_ref().is_some_and(|all| all.contains(name))
    }

    /// `hostRefusal()`.
    fn host_permitted(&self, text: &str) -> Result<(), String> {
        let unlisted =
            || "its host is not in security.outboundAllowedHosts".to_string();
        let host = Url::parse(text)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .filter(|h| !h.is_empty())
            .ok_or_else(unlisted)?;
        let e = self.engine;
        if e.rules.mode.enforces_paranoid_pki()
            && policy::internal_host_listed(&e.rules, &host)
        {
            return Ok(());
        }
        if self.admitted_by_chain(&host) {
            return Ok(());
        }
        e.outbound
            .list_permits(&host)
            .map_err(|internal| internal.unwrap_or_else(unlisted))
    }

    /// `dialability()`: whether an address a certificate names may be
    /// dialled at all.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn dialability(&self, uri: &str) -> Result<(), String> {
        if is_http(uri) {
            return self.host_permitted(uri);
        }
        if !is_ldap(uri) {
            return Err(
                "only http, https and ldap addresses are dialled".to_string()
            );
        }
        let parsed = ldap_url::parse(uri)?;
        let allowed = self.engine.ldap_policy();
        if allowed == "off" {
            return Err("pki.revocationLdap is off".to_string());
        }
        if !parsed.tls && allowed != "ldaps-and-ldap" {
            return Err("plain ldap is not dialled unless pki.revocationLdap \
                        is ldaps-and-ldap"
                .to_string());
        }
        self.host_permitted(uri)
    }

    /// `vetRevocationHost()`: the address to dial, or why none is.
    async fn vet(&self, host: &str) -> Result<Option<String>, String> {
        let e = self.engine;
        let vetted = if policy::internal_host_listed(&e.rules, host) {
            e.outbound.vet_exempt_host(host).await
        } else {
            e.outbound
                .vet_host(host, self.admitted_by_chain(host))
                .await
        };
        e.note_refused_host(host, vetted.as_ref().err().map(String::as_str));
        vetted
    }

    /// `fetchBytes()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn fetch_bytes(
        &self,
        url: &str,
        wanted: Wanted<'_>,
    ) -> Result<Vec<u8>, String> {
        let e = self.engine;
        let target =
            Url::parse(url).map_err(|_| format!("\"{}\" is not a URL", url))?;
        let secure = target.scheme() == "https";
        if !secure && target.scheme() != "http" {
            return Err(format!(
                "only http and https addresses are dialled, and this is {}:",
                target.scheme()
            ));
        }
        let file = e.setting_text("pki.revocationHttpsCaFile");
        if secure
            && !file.is_empty()
            && e.pem_file("pki.revocationHttpsCaFile").pems.is_empty()
            && e.rules.applies("tls-server-outbound", None)
        {
            tracing::warn!(
                "{}revocation: {} was not asked: pki.revocationHttpsCaFile names \"{}\", which cannot be used.",
                tag(codes::STS_PKI_0266),
                url,
                file
            );
            return Err("pki.revocationHttpsCaFile cannot be used".to_string());
        }
        let host = target.host_str().unwrap_or("").to_string();
        let address = self.vet(&host).await?;
        let trust = e
            .tls_trust("outbound-revocation-http", "pki.revocationHttpsCaFile")
            .map_err(|f| format!("the request could not be built: {}", f))?;
        let (cap, timeout) = (e.byte_cap(), e.fetch_timeout());
        let answered = tokio::time::timeout(
            timeout,
            e.outbound.http(HttpRequest {
                url: target.to_string(),
                address,
                body: wanted.body,
                content_type: wanted.content_type.to_string(),
                accept: wanted.accept.to_string(),
                user_agent: e.user_agent(),
                timeout,
                cap,
                trust,
            }),
        )
        .await
        .unwrap_or(HttpOutcome::TimedOut);
        match answered {
            HttpOutcome::Answered {
                status, location, ..
            } if (300..400).contains(&status) => Err(format!(
                "it answered {} redirecting to \"{}\", and a redirect is not followed — the address a certificate names is the only one its issuer signed",
                status, location
            )),
            HttpOutcome::Answered { status, .. }
                if !(200..300).contains(&status) =>
            {
                Err(format!("it answered HTTP {}", status))
            }
            HttpOutcome::Answered { body, .. } if body.len() <= cap => Ok(body),
            HttpOutcome::Answered { .. } | HttpOutcome::TooLarge => {
                Err(too_large(cap))
            }
            HttpOutcome::TimedOut => Err(timed_out(timeout)),
            HttpOutcome::Failed(why) => {
                Err(format!("the request failed: {}", why))
            }
        }
    }

    /// `fetchLdap()`: the values of the first attribute asked for that the
    /// one entry named carries.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn fetch_ldap(
        &self,
        url: &str,
        want: LdapWanted<'_>,
    ) -> Result<Result<Vec<Vec<u8>>, String>, Fault> {
        let parsed = ldap_url::parse(url)
            .and_then(|p| self.dialability(url).map(|()| p));
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(why) => {
                tracing::warn!(
                    "{}revocation: {} is not dialled: {}.",
                    tag(codes::STS_PKI_0128),
                    url,
                    why
                );
                return Ok(Err(why));
            }
        };
        let requested: Vec<String> = if parsed.attributes.is_empty() {
            want.defaults.iter().map(|d| (*d).to_string()).collect()
        } else {
            parsed.attributes.clone()
        };
        if let Some(stray) = requested
            .iter()
            .find(|one| !want.allowed.contains(&&*attribute_base(one)))
        {
            tracing::warn!(
                "{}revocation: {} asks for \"{}\", which is not where {} is kept.",
                tag(codes::STS_PKI_0128),
                url,
                stray,
                want.what
            );
            return Ok(Err(format!(
                "it asks for \"{}\", which is not an attribute {} is kept in",
                stray, want.what
            )));
        }
        let address = match self.vet(&parsed.host).await {
            Ok(address) => address,
            Err(why) => return Ok(Err(why)),
        };
        self.dial_ldap(url, parsed, requested, address).await
    }

    async fn dial_ldap(
        &self,
        url: &str,
        parsed: LdapUrl,
        requested: Vec<String>,
        address: Option<String>,
    ) -> Result<Result<Vec<Vec<u8>>, String>, Fault> {
        let e = self.engine;
        let (cap, timeout) = (e.byte_cap(), e.fetch_timeout());
        let trust = e.tls_trust(
            "outbound-revocation-ldap",
            "pki.revocationLdapCaFile",
        )?;
        let Ok(port) = u16::try_from(parsed.port) else {
            return Ok(Err(format!(
                "the client could not be built: {} is not a port",
                parsed.port
            )));
        };
        let outcome = tokio::time::timeout(
            timeout,
            e.outbound.ldap(LdapRequest {
                tls: parsed.tls,
                host: parsed.host,
                address,
                port,
                dn: parsed.dn.clone(),
                filter: parsed.filter,
                attributes: requested.clone(),
                timeout,
                cap,
                trust,
            }),
        )
        .await
        .unwrap_or(LdapOutcome::TimedOut);
        // The directory answered, and not usably: a warning of its own.
        let protocol = |why: String| {
            tracing::warn!(
                "{}revocation: the directory at {} did not answer usably: {}.",
                tag(codes::STS_PKI_0128),
                url,
                why
            );
            Err(why)
        };
        Ok(match outcome {
            LdapOutcome::TimedOut => Err(timed_out(timeout)),
            LdapOutcome::TooLarge => Err(too_large(cap)),
            LdapOutcome::Failed(why) => {
                Err(format!("the connection failed: {}", why))
            }
            LdapOutcome::SearchFailed(why) => {
                protocol(format!("the search failed: {}", why))
            }
            LdapOutcome::Referred(uris) => protocol(format!(
                "it answered with a referral to {}, and a referral is not followed — the address the issuer signed is the only one",
                uris.join(", ")
            )),
            LdapOutcome::Done { status, .. } if status != 0 => {
                protocol(format!(
                    "the directory answered result code {}{}",
                    status,
                    if status == 10 {
                        " (a referral, which is not followed)"
                    } else {
                        ""
                    }
                ))
            }
            LdapOutcome::Done { entries, .. } => match entries.as_slice() {
                [] => protocol(format!(
                    "there is no entry at \"{}\"",
                    parsed.dn
                )),
                [entry] => {
                    let found = requested.iter().find_map(|wanted| {
                        let base = attribute_base(wanted);
                        entry
                            .iter()
                            .find(|(name, _)| attribute_base(name) == base)
                            .map(|(_, values)| values)
                            .filter(|values| !values.is_empty())
                    });
                    match found {
                        Some(v)
                            if v.iter().map(Vec::len).sum::<usize>() > cap =>
                        {
                            Err(too_large(cap))
                        }
                        Some(values) => Ok(values.clone()),
                        None => protocol(format!(
                            "the entry at \"{}\" carries none of {}",
                            parsed.dn,
                            requested.join(", ")
                        )),
                    }
                }
                several => protocol(format!(
                    "it answered with {} entries where one was named",
                    several.len()
                )),
            },
        })
    }
}

fn too_large(cap: usize) -> String {
    format!(
        "it answered with more than {} bytes (pki.revocationMaxCrlBytes)",
        cap
    )
}

fn timed_out(timeout: std::time::Duration) -> String {
    format!(
        "it did not answer within {}ms (pki.revocationFetchTimeoutMs)",
        timeout.as_millis()
    )
}

/// `net.isIP()`, brackets aside.
// Hot path: asked of every certificate, and no span.
pub(super) fn is_ip(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok()
}
