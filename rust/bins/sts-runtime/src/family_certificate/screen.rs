// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The certificate on the sign-in screen's own connection
//! (`tls_server.js`'s `screenCertificateOffer()` and
//! `screenCertificateHolder()`). The session it ends in is of the realm that
//! was asked, so another realm's certificate is refused here.

use sts_authn_api::ports::{
    BoxFuture, CertificateDoor, CertificateHolder, ConnectionCertificate,
    OnConnection,
};
use sts_core::sentence::Sentence;

use super::*;

struct OnThis {
    family: CertificateSignIn,
    tls: sts_tls::TlsFacts,
    address: String,
}

impl std::fmt::Debug for OnThis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnThis")
    }
}

fn no(code: ErrorCode, which: &str) -> (ErrorCode, Sentence) {
    (code, Sentence::say(&format!("refusals.authn.{which}"), &[]))
}

impl OnThis {
    async fn held(&self) -> Result<CertificateHolder, (ErrorCode, Sentence)> {
        let me = &self.family;
        let trust = &me.shared.deps.trust;
        let none = || no(codes::STS_AUTHN_0463, "certificateNone");
        let peer = trust.verified_peer(&self.tls).ok_or_else(none)?;
        let verdict = trust.revocation_of(&peer).await;
        let holder = me.holder_of(&peer);
        let is_refused = verdict.as_ref().is_some_and(|one| one.refused);
        match &holder {
            Holder::NotStored { twice, why } if !is_refused => {
                tracing::info!(
                    "tls: the sign-in screen refused a client certificate \
                     from an outside certificate authority: {why}"
                );
                return Err(if *twice {
                    no(codes::STS_AUTHN_0469, "certificateStoredTwice")
                } else {
                    no(codes::STS_AUTHN_0468, "certificateNotStored")
                });
            }
            Holder::One(held) if held.realm != realm::current_id() => {
                tracing::info!(
                    "tls: the sign-in screen refused a client certificate \
                     issued in the \"{}\" realm.",
                    held.realm
                );
                let which = "certificateOtherRealm";
                return Err(no(codes::STS_AUTHN_0465, which));
            }
            _ => {}
        }
        if let Some(refusal) = me.refusal(verdict.as_ref(), &holder) {
            return Err(match refusal.kind {
                Reason::Revocation => {
                    no(codes::STS_AUTHN_0464, "certificateRevoked")
                }
                Reason::NotAnIdentity => {
                    no(codes::STS_AUTHN_0465, "certificateNotAPerson")
                }
                Reason::Application => {
                    no(codes::STS_AUTHN_0466, "certificateOfApplication")
                }
                Reason::NotStored => none(),
            });
        }
        let Holder::One(held) = holder else {
            return Err(none());
        };
        if held.name.is_empty() {
            return Err(none());
        }
        let card = me.card_of(&peer, &held.name).map_err(|why| {
            tracing::info!(
                "tls: the sign-in screen refused a PIV card authentication \
                 certificate: {why}"
            );
            (codes::STS_PIV_0013, Sentence::plain(why))
        })?;
        let address = self.address.clone();
        let credential = credential_of(&peer, &card);
        Ok(CertificateHolder {
            keep: Box::pin(me.clone().keep(peer, held.name.clone(), address)),
            username: held.name,
            amr: card.amr,
            smart_card: card.smart_card,
            credential,
        })
    }
}

impl ConnectionCertificate for OnThis {
    fn offered(&self) -> Option<String> {
        let me = &self.family;
        let trust = &me.shared.deps.trust;
        let peer = trust.verified_peer(&self.tls)?;
        let Holder::One(held) = me.holder_of(&peer) else {
            return None;
        };
        let is_ours =
            held.kind == "person" && held.realm == realm::current_id();
        if !is_ours || held.name.is_empty() || trust.known_refused(&peer) {
            return None;
        }
        Some(held.name)
    }

    fn holder(
        &self,
    ) -> BoxFuture<'_, Result<CertificateHolder, (ErrorCode, Sentence)>> {
        Box::pin(self.held())
    }
}

impl CertificateDoor for CertificateSignIn {
    fn on(
        &self,
        found: &axum::http::Extensions,
        address: &str,
    ) -> Option<OnConnection> {
        let tls = facts_of(found).filter(|one| one.authorized)?;
        Some(Arc::new(OnThis {
            family: self.clone(),
            tls,
            address: address.to_string(),
        }))
    }
}
