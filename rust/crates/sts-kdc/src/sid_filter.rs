// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SID filtering, [MS-PAC] 4.1.2.2: what of a PAC that arrived across a
//! trust is believed. `sidFilter()` of `kerberos/krb5_trusts.ts`, whose
//! rule numbers (R1 to R23) the comments keep.
//!
//! A partner's KDC writes the PAC, so without this it could put this
//! realm's own administrators group in one of its users' tickets.

use sts_kerberos::Krb5Result;

use crate::ndr::{FileTime, FileTimeSpec};
use crate::pac::{
    assemble_pac, buffer_type, encode_logon_info, Entry, ExtraSidSpec,
    GroupSpec, LogonInfo, LogonInfoSpec, Pac, USER_FLAG_EXTRA_SIDS,
    USER_FLAG_RESOURCE_GROUPS,
};
use crate::trusts::{Boundary, Trust, Trusts};

/// OTHER_ORGANIZATION, which selective authentication adds.
const OTHER_ORGANIZATION: &str = "S-1-5-1000";
/// Mandatory, enabled by default and enabled.
const SID_ATTRIBUTES: u32 = 7;

/// What became of a PAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filtered {
    /// The PAC to go on with. A changed one is UNSIGNED: the KDC signs what
    /// it issues.
    pub bytes: Vec<u8>,
    pub boundary: Boundary,
    pub removed: Vec<String>,
    pub added: Vec<String>,
    /// The types of the buffers left out: the device's, and claims a trust
    /// does not pass.
    pub dropped_buffers: Vec<u32>,
    /// Why the whole ticket is refused, or empty.
    pub refused: String,
    /// The SIDs the principal now carries; `None` where nothing said.
    pub sids: Option<Vec<String>>,
    /// Whom it is about, for the audit row.
    pub principal: String,
}

impl Filtered {
    // A hot path: a copy of the bytes, once per ticket; no span.
    pub(crate) fn untouched(bytes: &[u8], boundary: Boundary) -> Filtered {
        Filtered {
            bytes: bytes.to_vec(),
            boundary,
            removed: Vec::new(),
            added: Vec::new(),
            dropped_buffers: Vec::new(),
            refused: String::new(),
            sids: None,
            principal: String::new(),
        }
    }

    /// The SIDs a grant may be read from: none of a PAC that is refused.
    // A hot path: a copy, a few times a request; no span.
    pub(crate) fn believed(&self) -> Vec<String> {
        if self.refused.is_empty() {
            self.sids.clone().unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Did anything change? Only then is the row
    /// `krb5.trust.sid-filtered` written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn changed(&self) -> bool {
        !self.removed.is_empty()
            || !self.added.is_empty()
            || !self.dropped_buffers.is_empty()
    }

    /// The summary of that audit row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn summary(&self, partner: &str) -> String {
        let mut out = format!(
            "SID filtering on a ticket for {} that crossed the trust with \
             {partner} ({} boundary)",
            if self.principal.is_empty() {
                "?"
            } else {
                &self.principal
            },
            self.boundary.as_str()
        );
        if !self.removed.is_empty() {
            out.push_str(&format!(": removed {}", self.removed.join(", ")));
        }
        if !self.added.is_empty() {
            out.push_str(&format!("; added {}", self.added.join(", ")));
        }
        if !self.dropped_buffers.is_empty() {
            let types: Vec<String> =
                self.dropped_buffers.iter().map(u32::to_string).collect();
            out.push_str(&format!(
                "; dropped PAC buffer(s) of type {}",
                types.join(", ")
            ));
        }
        out.push('.');
        out
    }
}

/// The filtering class of a SID, [MS-PAC] 4.1.2.2's table.
enum Class {
    /// Filtered always: this machine's own authorities, or no SID at all.
    Always,
    Never,
    /// Enterprise Domain Controllers.
    Edc,
    /// A principal of a domain; a well-known RID of it when `forest`.
    Domain {
        domain: String,
        forest: bool,
    },
}

fn class_of(text: &str) -> Class {
    let parts: Vec<&str> = text.split('-').collect();
    let digits =
        |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if parts.len() < 3
        || parts[0] != "S"
        || parts[1] != "1"
        || !parts[2..].iter().all(digits)
    {
        return Class::Always;
    }
    // Past an i64 is past every authority and RID listed here.
    let numbers: Vec<u64> = parts[2..]
        .iter()
        .map(|p| p.parse().unwrap_or(u64::MAX))
        .collect();
    let subs = &numbers[1..];
    match (numbers[0], subs) {
        (4 | 10 | 18, _) => Class::Never,
        (5, [9]) => Class::Edc,
        (5, [15]) => Class::Never,
        (5, [21, 0, 0, 0, 496 | 497]) => Class::Never,
        (5, [21, a, b, c, rid]) => Class::Domain {
            domain: format!("S-1-5-21-{a}-{b}-{c}"),
            forest: *rid < 1000,
        },
        (5, [21, ..]) => Class::Always,
        (5, [first, ..]) if *first >= 1000 => Class::Never,
        _ => Class::Always,
    }
}

/// The facts one PAC is judged by.
struct Judge<'a> {
    boundary: Boundary,
    local_sid: &'a str,
    partner_sid: &'a str,
    logon_domain: &'a str,
    local_forest: &'a [String],
    trusted_forest: &'a [String],
}

impl Judge<'_> {
    fn outside(&self) -> bool {
        matches!(
            self.boundary,
            Boundary::CrossForest
                | Boundary::External
                | Boundary::QuarantinedExternal
        )
    }

    fn quarantined(&self) -> bool {
        matches!(
            self.boundary,
            Boundary::QuarantinedExternal | Boundary::QuarantinedWithinForest
        )
    }

    fn trusted(&self, domain: &str) -> bool {
        self.boundary == Boundary::CrossForest
            && self.trusted_forest.iter().any(|d| d == domain)
    }

    fn keeps(&self, sid: &str) -> bool {
        let (domain, forest) = match class_of(sid) {
            Class::Always => return false, // R1, R4, R23
            Class::Never => return true,   // R2
            // R3, R11, R14
            Class::Edc => {
                return matches!(
                    self.boundary,
                    Boundary::WithinForest | Boundary::QuarantinedWithinForest
                )
            }
            Class::Domain { domain, forest } => (domain, forest),
        };
        if forest {
            // R6, R7
            if domain == self.local_sid || domain != self.logon_domain {
                return false;
            }
            // R5
            if !matches!(
                self.boundary,
                Boundary::WithinForest | Boundary::PrivilegedIdentityManagement
            ) && domain != self.partner_sid
                && !self.trusted(&domain)
            {
                return false;
            }
        }
        // R9, R14
        if self.outside() && self.local_forest.contains(&domain) {
            return false;
        }
        // R10, R11
        if self.quarantined() {
            return domain == self.partner_sid;
        }
        // R12
        if self.boundary == Boundary::CrossForest {
            return self.trusted(&domain);
        }
        true // R13, R15
    }

    /// Why a PAC is refused whole, by whose domain its user is in.
    fn refusal(&self, partner: &str) -> Option<String> {
        let domain = self.logon_domain;
        if self.outside() && self.local_forest.iter().any(|d| d == domain) {
            return Some(format!(
                "R8: the PAC's logon domain {domain} is in this realm's \
                 forest, and it arrived across the {} trust with {partner} \
                 ([MS-PAC] 4.1.2.2, DomainSpecific)",
                self.boundary.as_str()
            ));
        }
        if self.quarantined()
            && !self.partner_sid.is_empty()
            && domain != self.partner_sid
        {
            return Some(format!(
                "R17: the user's domain {domain} is not the trusted domain \
                 {} of the quarantined trust with {partner}",
                self.partner_sid
            ));
        }
        if self.boundary == Boundary::CrossForest
            && !domain.is_empty()
            && !self.trusted(domain)
        {
            return Some(format!(
                "R17: the user's domain {domain} is not among the trusted \
                 forest's domains (forest trust information) of the trust \
                 with {partner}"
            ));
        }
        None
    }
}

fn time(t: &FileTime) -> FileTimeSpec {
    match t.date {
        _ if t.never => FileTimeSpec::Never,
        Some(ms) => FileTimeSpec::At(ms),
        None => FileTimeSpec::Unset,
    }
}

fn carried(
    info: &LogonInfo,
    logon_domain: &str,
    extra: &[ExtraSidSpec],
    resources: &[GroupSpec],
    resource_domain: &str,
) -> Vec<String> {
    let mut all = Vec::new();
    if !logon_domain.is_empty() {
        all.push(format!("{logon_domain}-{}", info.user_id));
        all.push(format!("{logon_domain}-{}", info.primary_group_id));
        for g in &info.groups {
            all.push(format!("{logon_domain}-{}", g.relative_id));
        }
    }
    all.extend(extra.iter().map(|one| one.sid.clone()));
    if !resource_domain.is_empty() {
        for g in resources {
            all.push(format!("{resource_domain}-{}", g.relative_id));
        }
    }
    let mut out: Vec<String> = Vec::with_capacity(all.len());
    for sid in all {
        if !sid.is_empty() && !out.contains(&sid) {
            out.push(sid);
        }
    }
    out
}

/// The logon information written again with the SIDs that are left.
fn rewritten(
    info: &LogonInfo,
    extra: &[ExtraSidSpec],
    resources: &[GroupSpec],
) -> Krb5Result<Vec<u8>> {
    let mut flags =
        info.user_flags & !(USER_FLAG_EXTRA_SIDS | USER_FLAG_RESOURCE_GROUPS);
    if !extra.is_empty() {
        flags |= USER_FLAG_EXTRA_SIDS;
    }
    if !resources.is_empty() {
        flags |= USER_FLAG_RESOURCE_GROUPS;
    }
    let mut session_key = [0u8; 16];
    for (to, from) in session_key.iter_mut().zip(&info.user_session_key) {
        *to = *from;
    }
    encode_logon_info(&LogonInfoSpec {
        logon_time: time(&info.logon_time),
        logoff_time: time(&info.logoff_time),
        kick_off_time: time(&info.kick_off_time),
        password_last_set: time(&info.password_last_set),
        password_can_change: time(&info.password_can_change),
        password_must_change: time(&info.password_must_change),
        effective_name: info.effective_name.clone(),
        full_name: info.full_name.clone(),
        logon_script: info.logon_script.clone(),
        profile_path: info.profile_path.clone(),
        home_directory: info.home_directory.clone(),
        home_directory_drive: info.home_directory_drive.clone(),
        logon_count: info.logon_count,
        bad_password_count: info.bad_password_count,
        user_id: info.user_id,
        primary_group_id: info.primary_group_id,
        groups: info
            .groups
            .iter()
            .map(|g| GroupSpec {
                relative_id: g.relative_id,
                attributes: Some(g.attributes),
            })
            .collect(),
        user_flags: Some(flags),
        user_session_key: session_key,
        logon_server: info.logon_server.clone(),
        logon_domain_name: info.logon_domain_name.clone(),
        logon_domain_id: info.logon_domain_id.as_ref().map(|s| s.text.clone()),
        user_account_control: info.user_account_control,
        sub_auth_status: info.sub_auth_status,
        last_successful_ilogon: time(&info.last_successful_ilogon),
        last_failed_ilogon: time(&info.last_failed_ilogon),
        failed_ilogon_count: info.failed_ilogon_count,
        extra_sids: extra.to_vec(),
        resource_group_domain_sid: info
            .resource_group_domain_sid
            .as_ref()
            .filter(|_| !resources.is_empty())
            .map(|s| s.text.clone()),
        resource_groups: resources.to_vec(),
    })
}

/// Filters the PAC of a ticket that arrived from `partner`. A partner with
/// no record is filtered as a quarantined one, which keeps the least.
/// `principal` names the client for the audit row, where the caller knows
/// it better than the PAC does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn filter(
    trusts: &Trusts<'_>,
    pac_bytes: &[u8],
    partner: &str,
    local_sid: &str,
    principal: Option<&str>,
) -> Krb5Result<Filtered> {
    let unknown = Trust {
        attributes: vec!["quarantined".to_string()],
        claims_transformation: "drop-all".to_string(),
        ..Trust::default()
    };
    let trust = trusts.of(partner).unwrap_or(&unknown);
    let boundary = trust.boundary();
    let mut local_forest = vec![local_sid.to_string()];
    local_forest.extend(
        trusts
            .all()
            .iter()
            .filter(|t| t.has("within-forest"))
            .map(|t| t.partner_sid.clone()),
    );
    local_forest.retain(|sid| !sid.is_empty());
    let mut trusted_forest: Vec<String> = trust
        .forest_domains
        .iter()
        .filter(|d| d.sid_enabled)
        .map(|d| d.sid.clone())
        .collect();
    if trusted_forest.is_empty() && !trust.partner_sid.is_empty() {
        trusted_forest.push(trust.partner_sid.clone());
    }
    let pac = Pac::parse(pac_bytes)?;
    let mut out = Filtered::untouched(pac_bytes, boundary);
    let Some(info) = pac.logon_info() else {
        return Ok(out);
    };
    let sid_text = |sid: &Option<crate::ndr::Sid>| {
        sid.as_ref().map(|s| s.text.clone()).unwrap_or_default()
    };
    let logon_domain = sid_text(&info.logon_domain_id);
    let judge = Judge {
        boundary,
        local_sid,
        partner_sid: &trust.partner_sid,
        logon_domain: &logon_domain,
        local_forest: &local_forest,
        trusted_forest: &trusted_forest,
    };
    if let Some(why) = judge.refusal(partner) {
        out.refused = why;
        return Ok(out);
    }
    let mut extra: Vec<ExtraSidSpec> = Vec::new();
    for one in &info.extra_sids {
        let sid = sid_text(&one.sid);
        if judge.keeps(&sid) {
            extra.push(ExtraSidSpec {
                sid,
                attributes: Some(one.attributes),
            });
        } else {
            out.removed.push(sid);
        }
    }
    if trust.has("cross-organization")
        && !extra.iter().any(|one| one.sid == OTHER_ORGANIZATION)
    {
        extra.push(ExtraSidSpec {
            sid: OTHER_ORGANIZATION.to_string(),
            attributes: Some(SID_ATTRIBUTES),
        });
        out.added.push(OTHER_ORGANIZATION.to_string());
    }
    let resource_domain = sid_text(&info.resource_group_domain_sid);
    let mut resources: Vec<GroupSpec> = Vec::new();
    for g in &info.resource_groups {
        let sid = format!("{resource_domain}-{}", g.relative_id);
        if !resource_domain.is_empty() && judge.keeps(&sid) {
            resources.push(GroupSpec {
                relative_id: g.relative_id,
                attributes: Some(g.attributes),
            });
        } else {
            out.removed.push(sid);
        }
    }
    let claims_pass = trust.claims_transformation == "allow-all";
    out.dropped_buffers = pac
        .buffers
        .iter()
        .map(|b| b.r#type)
        .filter(|t| match *t {
            buffer_type::DEVICE_INFO => true,
            buffer_type::CLIENT_CLAIMS | buffer_type::DEVICE_CLAIMS => {
                !claims_pass
            }
            _ => false,
        })
        .collect();
    out.sids = Some(carried(
        info,
        &logon_domain,
        &extra,
        &resources,
        &resource_domain,
    ));
    if !out.changed() {
        return Ok(out);
    }
    let logon = rewritten(info, &extra, &resources)?;
    let entries: Vec<Entry> = pac
        .buffers
        .iter()
        .filter(|b| !out.dropped_buffers.contains(&b.r#type))
        .filter_map(|b| {
            Some(Entry {
                r#type: b.r#type,
                bytes: if b.r#type == buffer_type::LOGON_INFO {
                    logon.clone()
                } else {
                    b.bytes.clone()?
                },
            })
        })
        .collect();
    out.bytes = assemble_pac(&entries).bytes;
    out.principal = match principal.filter(|p| !p.is_empty()) {
        Some(given) => given.to_string(),
        None => {
            let shown = |w: &Option<crate::ndr::WideString>| {
                w.as_ref().map(|w| w.to_text()).unwrap_or_default()
            };
            let domain = shown(&info.logon_domain_name);
            let mut name = shown(&info.effective_name);
            if !domain.is_empty() {
                name.push('@');
                name.push_str(&domain);
            }
            name
        }
    };
    Ok(out)
}
