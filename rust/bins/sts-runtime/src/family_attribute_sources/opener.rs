// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW A SOURCE IS REACHED (`AttributeSourceDrivers.pool()`): the host
//! judged and the connection made by the service's one outbound door, the
//! server held to the source's own authorities and its name, the password
//! from where the source says it is. There is no way to a source without
//! TLS, and none that leaves its server unverified.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use sts_attribute_sources::pool::{Material, Opener};
use sts_attribute_sources::wire::{BoxFuture, Link, Wire};
use sts_attribute_sources::{Source, Unread};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::secrets::{Secrets, SourceSecret};
use sts_pki::foreign::certificate_bundle;
use sts_store::keystore::secrets_reader;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::Anchors;
use sts_trust::ports::{FileProblem, NamedFiles as _};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;

use crate::family::FamilyDeps;
use crate::outbound::{
    Connection, Destination, Effect, OutboundDoor, Tls, Verify,
};
use crate::threads::Threads;
use crate::trust::Trust;

/// Whose truststores verify a source that asks for more than its own.
const USE_CASE: &str = "outbound-attribute-source";

pub(super) struct Outbound {
    trust: Arc<Trust>,
    secrets: Arc<Secrets>,
    threads: Threads,
}

impl Outbound {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn over(deps: &FamilyDeps) -> Outbound {
        Outbound {
            trust: deps.trust.clone(),
            secrets: Arc::new(secrets_reader(deps.settings.clone())),
            threads: deps.threads.clone(),
        }
    }

    /// What the server's certificate must chain to: the source's own
    /// authorities ALONE, unless it asks for the public ones too. A source
    /// that names none has the public ones, which are all there is.
    fn anchors(
        &self,
        source: &Source,
        material: &Material,
    ) -> Result<Anchors, Unread> {
        let given = [source.text("caCertificates"), material.ca_file.as_str()];
        let mut pems = Vec::new();
        for text in given.into_iter().filter(|text| !text.trim().is_empty()) {
            let (found, unreadable) = certificate_bundle(text);
            // Fewer authorities than were named would refuse the server
            // without a word of why.
            if found.is_empty() || unreadable > 0 {
                return Err(Unread::failed(format!(
                    "attribute source {} names a CA certificate that does \
                     not parse",
                    source.id()
                )));
            }
            pems.extend(found.into_iter().map(|one| one.pem));
        }
        if source.trusts_public_roots() {
            let policy = self.trust.outbound.policy();
            return policy
                .anchors(USE_CASE, &pems)
                .map_err(|e| Unread::failed(e.why));
        }
        Ok(Anchors {
            system: pems.is_empty(),
            pems,
        })
    }
}

// `readFile()`: a file the source names, held to `security.fileRoots`.
fn ca_file(trust: &Trust, source: &Source) -> Result<String, Unread> {
    let (id, file) = (source.id(), source.text("caFile"));
    if file.is_empty() {
        return Ok(String::new());
    }
    trust.files.read(file).map_err(|e| {
        Unread::failed(match e {
            FileProblem::NotAllowed => format!(
                "the CA file for attribute source {id} is not a file in a \
                 directory security.fileRoots lists"
            ),
            FileProblem::Io { message, .. } => format!(
                "the CA file {file} for attribute source {id} could not be \
                 read: {message}"
            ),
        })
    })
}

// The file a source names for its password, held to `security.fileRoots` as
// its CA file is: whoever writes the row names the file and the host what is
// in it goes to. One that is empty borrows a location of the service's own,
// which `Secrets::read_source()` judges.
fn password_file_allowed(trust: &Trust, source: &Source) -> Result<(), Unread> {
    let file = source.text("passwordRef").trim();
    if source.text("passwordProvider").trim() != "file" || file.is_empty() {
        return Ok(());
    }
    match trust.files.modified_ms(file) {
        Err(FileProblem::NotAllowed) => Err(Unread::new(
            codes::STS_ATTR_0006,
            format!(
                "the password file for attribute source {} is not a file in \
                 a directory security.fileRoots lists",
                source.id()
            ),
        )),
        // One that is not there is said by the read that follows.
        Ok(_) | Err(FileProblem::Io { .. }) => Ok(()),
    }
}

impl Opener for Outbound {
    fn material<'a>(
        &'a self,
        realm_id: &'a str,
        source: &'a Source,
    ) -> BoxFuture<'a, Result<Material, Unread>> {
        let (trust, secrets) = (self.trust.clone(), self.secrets.clone());
        let (source, realm_id) = (source.clone(), realm_id.to_string());
        let (ambient, rt) = (realm::current(), Handle::current());
        // Files are read here, and a secret store's client may.
        let read = self.threads.blocking.run(move || {
            realm::run_sync(ambient, || {
                let ca_file = ca_file(&trust, &source)?;
                password_file_allowed(&trust, &source)?;
                let password = rt
                    .block_on(secrets.read_source(&SourceSecret {
                        realm: &realm_id,
                        id: source.id(),
                        provider: source.text("passwordProvider"),
                        ref_: source.text("passwordRef"),
                        field: source.text("passwordField"),
                    }))
                    .map_err(|e| {
                        if let Some(cause) = e.cause {
                            tracing::warn!(
                                "{}attribute sources: the password of {} \
                                 could not be had.",
                                sts_core::log::tag(cause),
                                source.id()
                            );
                        }
                        Unread::new(e.code, e.why)
                    })?;
                Ok(Material { password, ca_file })
            })
        });
        Box::pin(async move { read.await.map_err(Unread::failed)? })
    }

    fn dial<'a>(
        &'a self,
        source: &'a Source,
        material: &'a Material,
    ) -> BoxFuture<'a, Result<Box<dyn Link>, Unread>> {
        Box::pin(async move {
            let (id, host) = (source.id(), source.text("host"));
            let door = &self.trust.outbound;
            let nobody = Exemption::default();
            let vetted = door.hosts().vet(host, &nobody);
            let vetted = vetted.await.map_err(|e| {
                Unread::new(
                    codes::STS_ATTR_0016,
                    format!(
                        "attribute source {id} cannot be dialled: {}",
                        e.why
                    ),
                )
            })?;
            let port = source.port().ok_or_else(|| {
                Unread::new(
                    codes::STS_ATTR_0005,
                    format!("attribute source {id} names no port"),
                )
            })?;
            let anchors = self.anchors(source, material)?;
            let mut to = Destination {
                host: host.to_string(),
                port,
                address: vetted.address,
                path: None,
                tls: None,
            };
            let connection = door
                .connect_kept(&to, Effect::Asks)
                .await
                .map_err(|e| unread(id, &e))?;
            to.host = source.server_name().to_string();
            to.tls = Some(Tls {
                verify: Verify::Against(anchors),
                identity: None,
                assess: true,
                pin: None,
            });
            let link = Plain {
                id: id.to_string(),
                door: door.clone(),
                connection,
                to,
            };
            Ok(Box::new(link) as Box<dyn Link>)
        })
    }
}

fn unread(id: &str, e: &crate::outbound::Unanswered) -> Unread {
    if let Some(code) = e.code {
        tracing::warn!(
            "{}attribute sources: no connection to {id}.",
            sts_core::log::tag(code)
        );
    }
    Unread::failed(format!(
        "attribute source {id} could not be read: {}",
        e.why
    ))
}

/// A connection that is not TLS yet, and all that it takes to become so.
struct Plain {
    id: String,
    door: Arc<OutboundDoor>,
    connection: Connection,
    to: Destination,
}

impl Link for Plain {
    fn secure(self: Box<Self>) -> BoxFuture<'static, Result<Wire, Unread>> {
        Box::pin(async move {
            let one = *self;
            let done = one.door.secure(one.connection, &one.to).await;
            done.map(|connection| Box::new(connection) as Wire)
                .map_err(|e| {
                    if let Some(code) = e.code {
                        tracing::warn!(
                            "{}attribute sources: the server of {} was not \
                             accepted.",
                            sts_core::log::tag(code),
                            one.id
                        );
                    }
                    Unread::failed(e.why)
                })
        })
    }
}

impl AsyncRead for Plain {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.connection).poll_read(cx, into)
    }
}

impl AsyncWrite for Plain {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.connection).poll_write(cx, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.connection).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.connection).poll_shutdown(cx)
    }
}
