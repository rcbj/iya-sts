// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE CERTIFICATE OF THE PERSON'S OWN, DESCRIBED FOR THEM (#2302;
//! `account_tokens.ts` and `account_openpgp.ts`, `certificateDetails()`): a
//! PIV certificate by its serial, and the S/MIME certificate mail to them is
//! encrypted to. Each is found on the caller's own entry, so nobody else's is
//! ever described.

use chrono::Utc;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_enroll::core::piv::slot_of;
use sts_enroll::core::{normal_serial, Entry};
use sts_mgmt_api::account::{refuse, AccountPorts, Asked, Out};
use sts_pki::smime::recipient_certificate;
use sts_pki::x509::keys::der_to_pem;

use super::Account;
use crate::admin_families::certificates::CertificateViews;

/// Where an entry holds what mail is encrypted to, in the order asked.
const SMIME: [&str; 2] =
    ["usersmimecertificate;binary", "usersmimecertificate"];

impl Account {
    /// `ownDetailsView()`. `None` before the authority is built.
    fn described(&self, pem: &str) -> Option<Out> {
        let deps = &self.shared.deps;
        let core = deps.trust.enrollment()?;
        let sets = deps.persistence.key_sets();
        let views = CertificateViews {
            authority: core.authority(),
            families: deps.trust.families()?,
            applications: Vec::new(),
            signing_keys: sets.and_then(|s| s.open(&realm::current_id())),
            // A person's certificate is under neither.
            listeners: None,
            others: Vec::new(),
        };
        Some(match views.own_view(pem) {
            Ok(view) => Out::ok(view),
            Err(why) => {
                tracing::error!(
                    "{}account: a person's certificate could not be \
                     described: {why}",
                    tag(codes::STS_ACCOUNT_0025)
                );
                refuse(
                    500,
                    codes::STS_ACCOUNT_0025,
                    "The certificate could not be described.".into(),
                    json!({}),
                )
            }
        })
    }

    /// `GET /account-api/tokens/certificate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn piv_certificate(&self, asked: &Asked<'_>) -> Option<Out> {
        let core = self.shared.deps.trust.enrollment()?;
        let serial = asked.asked("serial");
        let wanted = normal_serial(&serial.replace(':', ""));
        let text = |row: &Json, key: &str| {
            row[key].as_str().unwrap_or_default().to_string()
        };
        let mine = core.enrolled_of(&Entry::new("person", asked.who()));
        let found = mine.iter().find(|one| {
            slot_of(&text(one, "profile")).is_some()
                && normal_serial(&text(one, "serialHex")) == wanted
        });
        let Some(found) = found.filter(|_| !wanted.is_empty()) else {
            let shown: String = serial.chars().take(64).collect();
            return Some(refuse(
                404,
                codes::STS_ACCOUNT_0026,
                format!(
                    "No PIV certificate on your entry has the serial {shown}."
                ),
                json!({}),
            ));
        };
        self.described(&text(found, "certificatePem"))
    }

    /// `GET /account-api/openpgp/certificate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn smime_certificate(&self, asked: &Asked<'_>) -> Option<Out> {
        let entry = self.person_entry(asked.who()).unwrap_or_default();
        let values: Vec<String> = SMIME
            .iter()
            .filter_map(|name| entry["attributes"][name].as_array())
            .flatten()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect();
        match recipient_certificate(&values, Utc::now()) {
            Ok(held) => self.described(&der_to_pem(&held.der, "CERTIFICATE")),
            Err(reasons) => {
                tracing::debug!(
                    "account: no S/MIME certificate can receive: {}",
                    reasons.join("; ")
                );
                Some(refuse(
                    404,
                    codes::STS_ACCOUNT_0027,
                    "You have no S/MIME certificate.".into(),
                    json!({}),
                ))
            }
        }
    }
}
