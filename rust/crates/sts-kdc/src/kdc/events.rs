// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an exchange tells the rest of the service happened.

use serde::Serialize;
use sts_core::errors::ErrorCode;

use crate::sid_filter::Filtered;

/// One thing that happened, in the order it did.
#[derive(Debug, Clone)]
pub enum KdcEvent {
    /// `recordRefusedAuthentication()`: a refusal that names a client.
    RefusedAuthentication {
        presented: String,
        /// The KRB-ERROR's name.
        error: String,
        error_code: ErrorCode,
    },
    /// `recordTicket()`.
    Ticket(IssuedTicket),
    /// `recordAuthentication()`.
    Authentication {
        presented: String,
        method: String,
        application: Option<String>,
        note: String,
    },
    /// `delegation.record()`.
    Delegation(Box<DelegationRecord>),
    /// `applications.seen()`: a ticket went to this service. `spn` where the
    /// service is its own entry.
    ServiceSeen {
        application: String,
        spn: Option<String>,
        user: String,
    },
    /// `noteActivityForReview()`: a renewal is activity of the person.
    Activity { username: String },
    /// The audit row `krb5.trust.sid-filtered`; its sentence is
    /// [`Filtered::summary`].
    SidFiltered {
        partner: String,
        filtered: Box<Filtered>,
    },
}

/// A ticket issued. Never the ticket itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedTicket {
    /// `TGT` or `service ticket`.
    #[serde(skip)]
    pub kind: &'static str,
    pub client: String,
    pub realm: String,
    pub service: String,
    pub etype: String,
    pub expires_at: i64,
    /// `kerberos-pac` where the realm's claim rows were read, or empty.
    pub claim_set: String,
    pub username: String,
    pub pac_claims: usize,
}

/// A party of a delegation as the register shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Party {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presented: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    pub what: String,
}

/// A credential consumed or produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Token {
    pub kind: String,
    pub note: String,
}

/// The delegation mechanisms of this KDC, by the register's names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum ActKind {
    #[default]
    #[serde(rename = "krb5-s4u2self")]
    S4u2self,
    #[serde(rename = "krb5-s4u2proxy-classic")]
    S4u2proxyClassic,
    #[serde(rename = "krb5-s4u2proxy-rbcd")]
    S4u2proxyRbcd,
    #[serde(rename = "krb5-forwarded")]
    Forwarded,
}

/// One delegation, issued or refused.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationRecord {
    pub r#type: ActKind,
    pub initial: Party,
    pub intermediary: Party,
    pub target: Party,
    pub consumed: Vec<Token>,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub produced: Vec<Token>,
}

impl DelegationRecord {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refused(&self, reason: &str) -> DelegationRecord {
        DelegationRecord {
            outcome: "refused",
            reason: Some(reason.to_string()),
            ..self.clone()
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issued(
        &self,
        authorized_by: String,
        note: String,
    ) -> DelegationRecord {
        DelegationRecord {
            outcome: "issued",
            authorized_by: Some(authorized_by),
            note: Some(note),
            ..self.clone()
        }
    }
}
