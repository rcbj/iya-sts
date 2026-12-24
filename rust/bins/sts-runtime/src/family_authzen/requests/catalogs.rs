// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT MAY BE ASKED FOR UNDER A DENIAL: the entitlements the policy that
//! denied names, and the scopes under one of them, a page at a time. They
//! are read from the recorded denial, for the caller it was answered to.

use serde_json::{json, Value as Json};
use sts_authzen::access_request::asked::scopes_under;
use sts_authzen::access_request::shown::{ENTITLEMENT_POINTER, SCOPE_POINTER};
use sts_authzen::access_request::{
    same_tuple, text, texts, whole, APPROVED, CATALOGS_PATH, MAX_ID,
};
use sts_authzen::caller::application_of;
use sts_authzen::model;
use sts_core::errors::codes;
use sts_xacml::js::js_slice;

use super::submit::{Problem, Sent};
use super::Requests;

/// The parameter that names the entitlement a scope is under.
const SCOPE_PARAM: &str = "entitlement";
const PAGE: usize = 20;
const PAGE_MAX: usize = 50;
const MAX_SOUGHT: usize = 256;

fn items(value: &Json) -> &[Json] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// What is looked for, as the request's query says it.
struct Sought {
    q: String,
    under: String,
    limit: usize,
    cursor: String,
}

impl Sought {
    fn of(raw_query: &str) -> Sought {
        // The first of several.
        let first = |name: &str| {
            url::form_urlencoded::parse(raw_query.as_bytes())
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default()
        };
        let limit = first("limit").trim().parse::<f64>().unwrap_or(0.0);
        let limit = if limit >= 1.0 {
            limit.min(PAGE_MAX as f64) as usize
        } else {
            PAGE
        };
        let q = first("q").trim().to_lowercase();
        Sought {
            q: js_slice(&q, MAX_SOUGHT),
            under: js_slice(&first(SCOPE_PARAM), MAX_ID),
            limit,
            cursor: first("cursor"),
        }
    }

    // What a cursor is good for: this search and no other.
    fn tag(&self, scoped: bool) -> String {
        let mut of = self.q.clone();
        if scoped {
            of.push('\n');
            of.push_str(&self.under);
        }
        js_slice(&sts_gnap::store::digest(&of), 16)
    }

    fn offset(&self, tag: &str) -> Result<usize, Problem> {
        if self.cursor.is_empty() {
            return Ok(0);
        }
        let read = sts_crypto::b64::decode_loose(&self.cursor).ok();
        let read: Option<Json> =
            read.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        read.filter(|read| read["q"] == tag)
            .and_then(|read| read["o"].as_u64())
            .and_then(|at| usize::try_from(at).ok())
            .ok_or_else(|| {
                Problem::of(
                    400,
                    "",
                    codes::STS_AUTHZEN_0151,
                    "cursor is not one this Catalog Endpoint issued for this \
                     search.",
                )
            })
    }
}

impl Requests {
    // `catalogDenial()`: one answer whatever is missing, so that it says
    // nothing of another caller's denial.
    fn listed_denial(
        &self,
        sent: &Sent<'_>,
        evaluation: &str,
    ) -> Result<Json, Problem> {
        if !self.on().catalogs {
            return Err(Problem::of(
                403,
                "",
                codes::STS_AUTHZEN_0153,
                "The access request catalogs are turned off in this realm \
                 (authzen.accessRequestCatalogs).",
            ));
        }
        self.denial(evaluation)
            .filter(|row| {
                let application = text(&row["application"]);
                row["caller"] == sent.caller.name()
                    && !items(&row["terms"]["entitlements"]).is_empty()
                    && application_of(sent.scope, &application).is_ok()
            })
            .ok_or_else(|| {
                Problem::of(
                    404,
                    "",
                    codes::STS_AUTHZEN_0150,
                    "There is no catalog for this caller under that denial.",
                )
            })
    }

    /// `catalogsDocument()`.
    #[tracing::instrument(level = "debug", skip(self, sent))]
    pub(super) fn catalogs(
        &self,
        sent: &Sent<'_>,
        evaluation: &str,
    ) -> Result<Json, Problem> {
        let row = self.listed_denial(sent, evaluation)?;
        // An evaluation's id is base64url behind `eval_`, so a path as it is.
        let at = format!(
            "{}{CATALOGS_PATH}/{}",
            sent.base,
            text(&row["evaluationId"])
        );
        let mut fields = json!({ ENTITLEMENT_POINTER: {
            "endpoint": format!("{at}/entitlements"), "search_param": "q" } });
        let has_scopes = !items(&row["terms"]["entitlementScopes"]).is_empty();
        if self.on().scopes && has_scopes {
            fields[SCOPE_POINTER] = json!({
                "endpoint": format!("{at}/entitlement-scopes"),
                "search_param": "q",
                "scope_params": { SCOPE_PARAM: ENTITLEMENT_POINTER } });
        }
        let body = json!({ "fields": fields });
        Ok(model::held(
            "catalogs-document",
            body,
            "the Catalogs Document",
        ))
    }

    /// `catalogItems()`: of the entitlements, or of the scopes under one.
    #[tracing::instrument(level = "debug", skip(self, sent, raw_query))]
    pub(super) fn catalog(
        &self,
        sent: &Sent<'_>,
        evaluation: &str,
        raw_query: &str,
        scoped: bool,
    ) -> Result<Json, Problem> {
        let on = self.on();
        if scoped && on.catalogs && !on.scopes {
            return Err(Problem::of(
                403,
                "",
                codes::STS_AUTHZEN_0164,
                "The dependent access request catalog is turned off in this \
                 realm (authzen.accessRequestCatalogScopes).",
            ));
        }
        let row = self.listed_denial(sent, evaluation)?;
        let sought = Sought::of(raw_query);
        let entitlements = items(&row["terms"]["entitlements"]);
        let is_one =
            || entitlements.iter().any(|one| one["value"] == *sought.under);
        if scoped && !is_one() {
            return Err(Problem::of(
                400,
                "",
                codes::STS_AUTHZEN_0163,
                format!(
                    "{SCOPE_PARAM} must be one of the values the \
                     entitlements catalog lists."
                ),
            ));
        }
        let tag = sought.tag(scoped);
        let offset = sought.offset(&tag)?;
        let source = if scoped {
            scopes_under(&row["terms"], &sought.under)
        } else {
            entitlements.iter().collect()
        };
        let has = |one: &Json, name: &str| {
            text(&one[name]).to_lowercase().contains(&sought.q)
        };
        let matching: Vec<&Json> = source
            .into_iter()
            .filter(|one| has(one, "value") || has(one, "label"))
            .collect();
        let has_fields = !scoped && on.item_fields;
        let granted = if has_fields {
            self.granted(&row)
        } else {
            Vec::new()
        };
        let page: Vec<Json> = matching
            .iter()
            .skip(offset)
            .take(sought.limit)
            .map(|one| {
                let value = text(&one["value"]);
                let mut item = json!({ "value": value,
                                       "label": text(&one["label"]) });
                if !has_fields {
                    return item;
                }
                for (name, of) in [("risk_level", "risk"), ("owner", "owner")] {
                    let said = text(&one[of]);
                    if !said.is_empty() {
                        item[name] = json!(said);
                    }
                }
                if granted.contains(&value) {
                    item["granted"] = json!(true);
                }
                item
            })
            .collect();
        let mut body = json!({ "items": page, "total": matching.len() });
        let next = offset.saturating_add(sought.limit);
        if next < matching.len() {
            let cursor = json!({ "o": next, "q": tag }).to_string();
            body["next_cursor"] =
                json!(sts_crypto::b64::encode(cursor.as_bytes()));
        }
        Ok(model::held(
            "catalog-response",
            body,
            "the Catalog Endpoint",
        ))
    }

    /// `grantedValues()`: the entitlements an approval of the same question
    /// gives already.
    #[tracing::instrument(level = "debug", skip_all)]
    fn granted(&self, denial: &Json) -> Vec<String> {
        let subject = text(&denial["subject"]["id"]);
        if subject.trim().is_empty() {
            return Vec::new();
        }
        let now = self.now();
        let mut held: Vec<String> = Vec::new();
        for id in self.stores().about(&subject) {
            let Some(task) = self.task(&id) else {
                continue;
            };
            let approval = &task["approval"];
            let value = text(&task["entitlement"]);
            let is_live = task["status"] == APPROVED
                && approval.is_object()
                && whole(&approval["revokedAt"]) == 0
                && whole(&approval["approvedUntil"]) > now;
            let is_same = task["requester"] == denial["caller"]
                && task["application"] == denial["application"]
                && same_tuple(&task, denial, &texts(&task["contextMembers"]));
            if is_live && is_same && !value.is_empty() && !held.contains(&value)
            {
                held.push(value);
            }
        }
        held
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_of_its_search() {
        let one = Sought::of("q=%20Read&limit=900&q=other&cursor=");
        assert_eq!((one.q.as_str(), one.limit), ("read", PAGE_MAX));
        assert_eq!(Sought::of("limit=-3").limit, PAGE);
        assert_eq!(Sought::of("limit=2.9").limit, 2);
        let tag = one.tag(false);
        let made = json!({ "o": 7, "q": tag }).to_string();
        let mut next = one;
        next.cursor = sts_crypto::b64::encode(made.as_bytes());
        assert_eq!(next.offset(&tag).ok(), Some(7));
        next.q = "write".into();
        assert!(next.offset(&next.tag(false)).is_err());
        next.cursor = "nothing".into();
        assert!(next.offset(&tag).is_err());
    }
}
