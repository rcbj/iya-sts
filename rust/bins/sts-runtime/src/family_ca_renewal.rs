// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SCHEDULED RENEWAL OF THE CERTIFICATE AUTHORITIES (`pki.ca-renew` of
//! `common/key_renewal.ts`, #2220). This decides WHEN and says what was
//! done; what a renewal is belongs to `sts_pki::authority::ca_renewal`.
//!
//! It has no Run now, as in Node: a deliberate change of an authority's key
//! is Replace the Root or Reissue this CA, which are acts of their own.
//!
//! The listeners need no telling. They follow the authorities
//! (`Listeners::follow_authorities()`) on every node, and are issued a
//! certificate under the renewed one.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit;
use sts_pki::authority::ca_renewal::{Planned, Renewed};
use sts_pki::authority::Authority;

use crate::family::{Family, Opened, Shared};

const JOB: &str = "pki.ca-renew";
const DAY_MS: f64 = 86_400_000.0;

pub struct CaRenewal {
    shared: Arc<Shared>,
    authority: OnceLock<Arc<Authority>>,
}

fn named(one: &Planned) -> String {
    let of = match (one.tier, one.scope.as_str()) {
        ("root", _) => "the service".to_string(),
        (_, "") => "\"default\"".to_string(),
        (_, scope) => format!("\"{scope}\""),
    };
    let space = if one.use_case.is_empty() { "" } else { " " };
    format!("{}{space}{} of {of}", one.tier, one.use_case)
}

impl CaRenewal {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(CaRenewal {
            shared,
            authority: OnceLock::new(),
        })
    }

    fn opened(&self) -> Result<Arc<Authority>, String> {
        self.authority.get().cloned().ok_or_else(|| {
            "the certificate authority has not been opened here".to_string()
        })
    }

    /// `caOffReason()`.
    fn off_reason(&self) -> String {
        let settings = &self.shared.deps.settings;
        let is_on = |key: &str| settings.value_of(key).as_bool();
        let has_root = match self.opened() {
            Ok(authority) => authority.has_root(),
            Err(why) => return why,
        };
        if !is_on("pki.caRenewal") {
            "pki.caRenewal is off".to_string()
        } else if !is_on("pki.autoBuild") && !has_root {
            "there is no certificate authority (pki.autoBuild is off)"
                .to_string()
        } else {
            String::new()
        }
    }

    fn say(&self, one: &Planned, done: Result<&Renewed, (&str, &str)>) {
        let name = named(one);
        let mut detail = json!({ "scope": one.scope, "tier": one.tier,
            "useCase": (!one.use_case.is_empty()).then_some(&one.use_case) });
        let told = |(serial, until): &(String, String)| json!({ "serialHex": serial, "notAfter": until });
        let mut row = json!({ "action": "pki.ca.renew", "category": "service",
            "protocol": "PKI", "channel": "scheduler" });
        match done {
            Ok(renewed) => {
                detail["from"] = told(&renewed.from);
                detail["to"] = told(&renewed.to);
                row["outcome"] = json!("success");
                row["summary"] = json!(format!(
                    "The {name} CA certificate was renewed over the same \
                     key{}",
                    if one.tier == "root" {
                        "; the Root it replaced stays published until it \
                         expires"
                    } else {
                        ""
                    }
                ));
            }
            Err((code, why)) => {
                detail["why"] = json!(why);
                row["outcome"] = json!("failure");
                row["errorCode"] = json!(code);
                row["summary"] = json!(format!(
                    "The {name} CA certificate could not be renewed"
                ));
            }
        }
        row["detail"] = detail;
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("a renewal's audit row was not kept.");
        }
    }

    /// `renewCasDue()`: top down, planned again after each tier, since a
    /// renewed parent is what lets one inside its lead gain anything. Each
    /// is a step of its own: one that fails undoes itself alone.
    async fn renew(self: Arc<Self>, ctx: RunContext) -> Result<Json, String> {
        let authority = self.opened()?;
        let now = (ctx.now_ms)() as i64;
        let (mut renewed, mut failed) = (Vec::new(), Vec::new());
        for tier in ["root", "intermediate", "issuing"] {
            let plan = authority.ca_renewal_plan(now);
            for one in plan.into_iter().filter(|o| o.tier == tier && o.due) {
                if !(ctx.still_owner)() {
                    return Ok(json!({
                        "summary": format!(
                            "{} renewed; stopped, this node no longer owns \
                             the run", renewed.len()),
                        "renewed": renewed,
                    }));
                }
                let done = unit::item(1, || {
                    let (pki, one) = (authority.clone(), one.clone());
                    self.shared.waiting(String::new(), move || {
                        pki.renew_ca_certificate(
                            &one.scope,
                            one.tier,
                            &one.use_case,
                            now,
                        )
                    })
                });
                let code = codes::STS_PKI_0310.as_str();
                let (code, why) = match done.await {
                    Ok(Ok(Ok(None))) => continue,
                    Ok(Ok(Ok(Some(done)))) => {
                        self.say(&one, Ok(&done));
                        renewed.push(named(&one));
                        continue;
                    }
                    Ok(Ok(Err(r))) => (r.code.as_str(), r.sentence()),
                    Ok(Err(why)) => (code, why),
                    Err(refusal) => (code, refusal.why),
                };
                self.say(&one, Err((code, &why)));
                failed.push(format!("{} ({why})", named(&one)));
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "{}{} CA certificate(s) could not be renewed: {}",
                tag(codes::STS_PKI_0310),
                failed.len(),
                failed.join("; ")
            ));
        }
        let plan = authority.ca_renewal_plan(now);
        let waiting = plan.iter().filter(|one| one.waits_for_parent).count();
        let mut summary = format!("{} renewed", renewed.len());
        if waiting > 0 {
            summary.push_str(&format!(", {waiting} waiting for a parent"));
        }
        Ok(json!({ "summary": summary, "renewed": renewed }))
    }
}

impl Family for CaRenewal {
    fn name(&self) -> &'static str {
        "ca-renewal"
    }

    fn opened(&self, services: &Opened) {
        if self.authority.set(services.pki.clone()).is_err() {
            tracing::debug!("the certificate authority is known already.");
        }
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut job = JobSpec::new(
            JOB,
            "CA certificate renewal",
            "Renews the Root, then each Intermediate, then each Issuing CA \
             inside its lead (pki.rootRenewalLeadDays, \
             pki.caRenewalLeadDays) over the same key and subject, so \
             everything it signed still verifies. A renewed Root is \
             published beside the one it replaces until that expires. An \
             imported CA is the operator's to renew.",
            "common/key_renewal.ts",
            Schedule::Every(Arc::new(|| DAY_MS)),
        );
        job.manual = false;
        let asked = self.clone();
        job.off = Some(Arc::new(move |_: &str| Ok(asked.off_reason())));
        let me = self;
        job.run = Some(Arc::new(move |ctx: RunContext| {
            Box::pin(me.clone().renew(ctx))
        }));
        vec![job]
    }
}
