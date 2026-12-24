// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A right's limits as a person approving it lowered them
//! (`LimitsForm.lowered()`, `common/limits_form.ts`).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use crate::limits;
use crate::refusal::Refusal;
use crate::store::list;
use crate::{js, rights::Rights};

/// A posted form, read by field name.
pub trait PostedForm: Send + Sync {
    fn value(&self, name: &str) -> Option<String>;
    /// The values of a field that may be repeated.
    fn values(&self, name: &str) -> Vec<String>;
}

/// The name of one limit's control.
// A hot path, one string: no span.
pub fn field(token: usize, right: usize, member: &str) -> String {
    format!("lim_t{token}r{right}_{member}")
}

/// `controls()`: one right's limits as the controls [`lowered`] reads back,
/// or '' for a right without any. `esc` is the page's escaper.
#[tracing::instrument(level = "debug", skip(limits, esc))]
pub fn controls(
    limits: &Json,
    token: usize,
    right: usize,
    esc: &dyn Fn(&str) -> String,
) -> String {
    if !limits.is_object() {
        return String::new();
    }
    let input = |member: &str, value: &str, mode: &str| {
        format!(
            "<input name=\"{}\" value=\"{}\" inputmode=\"{mode}\" \
             size=\"24\">",
            field(token, right, member),
            esc(value)
        )
    };
    let said = |member: &str| js::string(&limits[member]);
    let mut out = String::new();
    for row in limits::rows(limits) {
        let member = js::string(&row["member"]);
        let control = match member.as_str() {
            "amount" => format!(
                "at most {} {}",
                input("amount", &said("amount"), "decimal"),
                esc(&js::or_empty(limits.get("currency")))
            ),
            // Drawn beside the amount; a currency never changes.
            "currency" => continue,
            "count" => format!(
                "at most {} operations",
                input("count", &said("count"), "numeric")
            ),
            "receiver" => {
                let name = field(token, right, "receiver");
                let all = limits::receivers_of(limits).unwrap_or_default();
                let boxes: Vec<String> = all
                    .iter()
                    .map(|one| {
                        let one = esc(one);
                        format!(
                            "<label><input type=\"checkbox\" \
                             name=\"{name}\" value=\"{one}\" checked> \
                             {one}</label>"
                        )
                    })
                    .collect();
                format!(
                    "<input type=\"hidden\" name=\"{}\" value=\"1\">only \
                     to {}",
                    field(token, right, "receiverShown"),
                    boxes.join(" ")
                )
            }
            "interval" => format!(
                "resetting on {} <span class=\"sub\">(ISO 8601: \
                 R[n]/start/period; a longer period or fewer repetitions is \
                 lower)</span>",
                input("interval", &said("interval"), "text")
            ),
            "window" if limits["window"].is_object() => {
                let end = |name: &str| {
                    let held = js::or_empty(limits["window"].get(name));
                    input(name, &held, "text")
                };
                format!(
                    "not before {} and not after {}",
                    end("notBefore"),
                    end("notAfter")
                )
            }
            _ => format!(
                "{} <span class=\"sub\">(the API's own; it cannot be \
                 changed here)</span>",
                esc(&format!(
                    "{} {}",
                    js::string(&row["label"]),
                    js::string(&row["value"])
                ))
            ),
        };
        out.push_str(&format!("<div>{control}</div>"));
    }
    format!(
        "<div class=\"limits\"><span>Limits \u{2014} you may lower any of \
         them, never raise one:</span>{out}</div>"
    )
}

fn digits(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// A number as its text, when it is plainly one.
fn plain_number(text: &str, fraction: usize) -> Option<f64> {
    let sound = match text.split_once('.') {
        None => digits(text, 15),
        Some((whole, rest)) => digits(whole, 15) && digits(rest, fraction),
    };
    sound.then(|| text.parse().ok()).flatten()
}

fn propose(
    was: &Json,
    right: &Json,
    at: (usize, usize),
    posted: &dyn PostedForm,
) -> Result<Json, Refusal> {
    let mut next = was.clone();
    let value = |member: &str| {
        posted
            .value(&field(at.0, at.1, member))
            .map(|text| text.trim().to_string())
    };
    let changed = |member: &str| {
        let held = was.get(member)?;
        value(member).filter(|got| *got != js::string(held))
    };
    if let Some(got) = changed("amount") {
        // The spelling the request used: a number stays a number.
        let number =
            plain_number(&got, 6).filter(|_| was["amount"].is_number());
        next["amount"] = number.map_or_else(|| json!(got), js::num);
    }
    if let Some(got) = changed("count") {
        let number = plain_number(&got, 0).filter(|_| !got.contains('.'));
        next["count"] = number.map_or_else(|| json!(got), js::num);
    }
    let shown = value("receiverShown").as_deref() == Some("1");
    if let Some(before) = limits::receivers_of(was).filter(|_| shown) {
        let kept = posted.values(&field(at.0, at.1, "receiver"));
        if kept.is_empty() && !before.is_empty() {
            return Err(Refusal::new(
                codes::STS_GNAP_0866,
                format!(
                    "Every receiver of \"{}\" was unticked; untick the \
                     right itself to leave it out.",
                    js::string_of(right.get("type"))
                ),
            ));
        }
        if kept.len() != before.len()
            || kept.iter().any(|one| !before.contains(one))
        {
            next["receiver"] = match kept.as_slice() {
                [one] if was["receiver"].is_string() => json!(one),
                _ => json!(kept),
            };
        }
    }
    if was["interval"].is_string() {
        if let Some(got) = changed("interval") {
            next["interval"] = json!(got);
        }
    }
    if let Some(window) = was["window"].as_object() {
        for end in ["notBefore", "notAfter"] {
            let held = js::or_empty(window.get(end));
            match value(end) {
                Some(got) if got != held => {
                    if let Some(map) = next["window"].as_object_mut() {
                        if got.is_empty() {
                            map.shift_remove(end);
                        } else {
                            map.insert(end.to_string(), json!(got));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(next)
}

/// A token with the rights left ticked, each with its place among the
/// rights asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticked {
    /// The token as asked for, its `access` aside.
    pub token: Json,
    pub rights: Vec<(usize, Json)>,
}

/// The rights left ticked: `t0r1` is the second right of the first token.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ticked(asked: &[Json], names: &[String]) -> Vec<Ticked> {
    asked
        .iter()
        .enumerate()
        .map(|(t, token)| Ticked {
            token: json!({
                "label": token["label"], "bearer": token["bearer"],
            }),
            rights: list(&token["access"])
                .iter()
                .cloned()
                .enumerate()
                .filter(|(r, _)| names.contains(&format!("t{t}r{r}")))
                .collect(),
        })
        .collect()
}

/// The tokens of the ticked rights, their limits as they were asked for.
#[tracing::instrument(level = "trace", skip_all)]
pub fn as_asked(ticked: &[Ticked]) -> Vec<Json> {
    ticked
        .iter()
        .map(|one| {
            let mut token = one.token.clone();
            token["access"] =
                one.rights.iter().map(|(_, right)| right.clone()).collect();
            token
        })
        .collect()
}

/// `lowered()`: the ticked rights with the limits the form posted, each
/// within the limit asked for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lowered(
    ticked: &[Ticked],
    posted: &dyn PostedForm,
    rights: &Rights,
) -> Result<Vec<Json>, Refusal> {
    let mut out = Vec::new();
    for (t, one) in ticked.iter().enumerate() {
        let mut access = Vec::new();
        for (r, right) in &one.rights {
            let was = &right["limits"];
            if !was.is_object() {
                access.push(right.clone());
                continue;
            }
            let next = propose(was, right, (t, *r), posted)?;
            if let Some(raised) = limits::raised(Some(was), Some(&next)) {
                return Err(Refusal::new(
                    codes::STS_GNAP_0866,
                    format!(
                        "The limits of \"{}\" may only be lowered here: \
                         {raised}.",
                        js::string_of(right.get("type"))
                    ),
                ));
            }
            let mut right = right.clone();
            right["limits"] = next;
            let whole = [json!({ "access": [right.clone()] })];
            rights
                .conforms(&whole)
                .map_err(|e| Refusal::new(codes::STS_GNAP_0867, e.why))?;
            access.push(right);
        }
        let mut token = one.token.clone();
        token["access"] = Json::Array(access);
        out.push(token);
    }
    Ok(out)
}
