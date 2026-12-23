// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SIGNING IN THROUGH A PARTNER, as the screen and the chooser offer it
//! (`partnersOf()`, `partnerLinks()`, `selectIdpView()` and
//! `refreshPartners()` of `authn/authn.ts`). Which partners there are is the
//! register's to say, through [`HomeRealms`]; here is what a browser is
//! shown of them.

use super::*;

/// The calling protocol's own rows.
// A hot path: no span.
pub(super) fn details_of(record: &Json) -> Vec<Json> {
    let rows = record["details"].as_array().into_iter().flatten();
    rows.map(|d| {
        let note = d.get("note").filter(|n| truthy(Some(n)));
        let value = d.get("value").filter(|v| !v.is_null());
        json!({
            "label": text(d.get("label")),
            "value": value.map(|v| text(Some(v))).unwrap_or_default(),
            "note": note.map(|n| text(Some(n))).unwrap_or_default(),
        })
    })
    .collect()
}

/// The partners of a record that can be used, as they are offered.
fn usable(record: &Json) -> Vec<&Json> {
    let all = record["federation"]["usable"].as_array();
    all.into_iter()
        .flatten()
        .map(|one| &one["option"])
        .collect()
}

/// `partnerLinks()`: the whole request comes back with the person, as the
/// path on this service the record holds. `application` is named for its
/// own partners alone, since a use is counted for the pair.
fn links(record: &Json, options: &[&Json], application: &str) -> Vec<Json> {
    let back = encode_component(&text(record.get("returnTo")));
    let of = match application {
        "" => String::new(),
        name => format!("&application={}", encode_component(name)),
    };
    let link = |one: &&Json| {
        let id = text(one.get("id"));
        let category = match text(one.get("category")) {
            none if none.is_empty() => "enterprise".to_string(),
            category => category,
        };
        json!({
            "id": id,
            "label": text(one.get("label")),
            "protocolLabel": text(one.get("protocolLabel")),
            "peer": text(one.get("peer")),
            "category": category,
            "provider": text(one.get("provider")),
            "href": format!(
                "/federation/login/{}?returnTo={back}{of}",
                encode_component(&id)
            ),
        })
    };
    options.iter().map(link).collect()
}

impl SignIn {
    /// `partnersOf(record)`: the application's own partners, whatever the
    /// setting says; else every usable one, where the setting offers them;
    /// null for none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn partners_offered(&self, record: &Json) -> Json {
        let own = usable(record);
        if !own.is_empty() {
            let kind = if own.len() > 1 { "own-many" } else { "own-one" };
            return json!({ "kind": kind, "options": links(record, &own, "") });
        }
        if !truthy(Some(&self.facts.setting("federation.loginButtons"))) {
            return Json::Null;
        }
        let all = self.homes.offered();
        let all: Vec<&Json> = all.iter().collect();
        if all.is_empty() {
            return Json::Null;
        }
        json!({ "kind": "any", "options": links(record, &all, "") })
    }

    /// `refreshPartners(record)`: the application's partners as they are
    /// now, on the record too, for the screen reads the same ones. How many
    /// can be used. A relationship that sends its partner's people on named
    /// the one there is, and stays as it was.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh_partners(&self, record: &mut Json) -> usize {
        if record["mechanismSource"] != "relationship" {
            let application = text(record.get("application"));
            let fresh = match self.homes.partners_of(&application) {
                Ok(fresh) => fresh.unwrap_or(Json::Null),
                Err(why) => {
                    // Those the sign-in was begun with stay.
                    tracing::warn!("authn: {why}");
                    return usable(record).len();
                }
            };
            if record["federation"] != fresh {
                let id = text(record.get("id"));
                // This member alone: another request may have written one.
                self.stores.pending.update(&id, |held| {
                    held["federation"] = fresh.clone();
                });
                record["federation"] = fresh;
            }
        }
        usable(record).len()
    }

    /// `selectIdpView(req, record)`: the chooser's view.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn select_idp_view(&self, call: &Call, record: &Json) -> Json {
        let application = text(record.get("application"));
        let problems = record["federation"]["problems"].as_array();
        let problems = problems.into_iter().flatten().map(|p| text(Some(p)));
        json!({
            "id": text(record.get("id")),
            "base": call.base,
            "protocol": text(record.get("protocol")),
            "application": application,
            "problems": problems.collect::<Vec<_>>(),
            "partners": links(record, &usable(record), &application),
            "details": details_of(record),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partners_address_carries_the_request_and_no_markup_of_its_own() {
        let option = json!({ "id": "a b/c", "label": "A" });
        let record = json!({ "returnTo": "/oauth2/authorize?a=1&b=2" });
        let made = links(&record, &[&option], "app&x");
        assert_eq!(
            made[0]["href"],
            "/federation/login/a%20b%2Fc?returnTo=%2Foauth2%2Fauthorize%3F\
             a%3D1%26b%3D2&application=app%26x"
        );
        assert_eq!(made[0]["category"], "enterprise");
        let unnamed = links(&record, &[&option], "");
        assert!(!unnamed[0]["href"].as_str().unwrap().contains("application"));
    }
}
