// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR SENDS (`admin-core/admin_actions.ts`'s SPIFFE
//! acts), read as JavaScript reads it: a form's text, or JSON's own types.

use serde_json::Value as Json;

use crate::id::SpiffeId;
use crate::js;
use crate::registry::{Registration, Selector};

/// The body of an act.
#[derive(Clone, Copy)]
pub struct Form<'a>(pub &'a Json);

/// `spiffeCommaList(value)`.
fn comma_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(js::trim)
        .filter(|one| !one.is_empty())
        .map(str::to_string)
        .collect()
}

fn selectors(text: &str) -> Vec<Selector> {
    let all = comma_list(text);
    all.iter().filter_map(|one| Selector::parse(one)).collect()
}

/// `parseInt(text, 10) || 0`.
fn whole(text: &str) -> i64 {
    let text = js::trim(text);
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let digits = digits.bytes().take_while(u8::is_ascii_digit);
    let n = digits.fold(0_i64, |n, d| {
        n.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    });
    sign * n
}

impl Form<'_> {
    /// `String(body[name] || '').trim()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn text(&self, name: &str) -> String {
        js::trim(&js::text_or_empty(&self.0[name])).to_string()
    }

    /// The elements of a list, or of a text separated by commas.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list(&self, name: &str) -> Vec<String> {
        comma_list(&match &self.0[name] {
            Json::Null => String::new(),
            value => js::string(Some(value)),
        })
    }

    /// The registration entry a `create` asks for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn registration(&self, domain: &str) -> Result<Registration, String> {
        let parent_id = match self.text("parentId") {
            none if none.is_empty() => SpiffeId::server(domain)?.id,
            named => named,
        };
        let number = |name| whole(&js::text_or_empty(&self.0[name]));
        Ok(Registration {
            spiffe_id: self.text("spiffeId"),
            parent_id,
            selectors: selectors(&self.list("selectors").join(",")),
            dns_names: self.list("dnsNames"),
            federates_with: self.list("federatesWith"),
            x509_svid_ttl: number("x509SvidTtl"),
            jwt_svid_ttl: number("jwtSvidTtl"),
            hint: self.text("hint"),
            ..Registration::default()
        })
    }

    /// What an `update` changes, `None` for a field that is not offered
    /// (`SPIFFE_FIELD_ATTRIBUTES`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn change(&self) -> Option<impl Fn(&mut Registration)> {
        let raw = match self.0.get("value") {
            None => String::new(),
            value => js::string(value),
        };
        type Set = fn(&mut Registration, &str);
        let set: Set = match self.text("field").as_str() {
            "spiffeId" => |r, v| r.spiffe_id = js::trim(v).into(),
            "parentId" => |r, v| r.parent_id = js::trim(v).into(),
            "hint" => |r, v| r.hint = js::trim(v).into(),
            "selectors" => |r, v| r.selectors = selectors(v),
            "dnsNames" => |r, v| r.dns_names = comma_list(v),
            "federatesWith" => |r, v| r.federates_with = comma_list(v),
            "x509SvidTtl" => |r, v| r.x509_svid_ttl = whole(v),
            "jwtSvidTtl" => |r, v| r.jwt_svid_ttl = whole(v),
            "expiresAt" => |r, v| r.expires_at = whole(v),
            "admin" => |r, v| r.admin = says_yes(v),
            "downstream" => |r, v| r.downstream = says_yes(v),
            "storeSvid" => |r, v| r.store_svid = says_yes(v),
            _ => return None,
        };
        Some(move |r: &mut Registration| set(r, &raw))
    }

    /// A join token's `ttl`: 0 where none was sent, `None` for one that is
    /// not a whole positive number of seconds an expiry can be told for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn token_ttl(&self, now_ms: i64) -> Option<i64> {
        let sent = &self.0["ttl"];
        if sent.is_null() || js::trim(&js::string(Some(sent))).is_empty() {
            return Some(0);
        }
        // A JavaScript date ends 8.64e15 ms after the epoch.
        let latest = (8_640_000_000_000_000 - now_ms) / 1000;
        let n = js::number(Some(sent));
        let fits = n.fract() == 0.0 && n > 0.0 && n <= latest as f64;
        fits.then_some(n as i64)
    }
}

fn says_yes(text: &str) -> bool {
    let text = js::trim(text).to_ascii_lowercase();
    ["1", "true", "yes", "on"].contains(&text.as_str())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use serde_json::json;

    #[test]
    fn an_entry_is_read_from_text_and_from_lists() {
        let body = json!({ "spiffeId": " spiffe://a.example/w ",
            "selectors": "unix:uid:7, ,nonsense", "dnsNames": ["a", "b,c"],
            "x509SvidTtl": "60s", "jwtSvidTtl": 90 });
        let r = Form(&body).registration("a.example").unwrap();
        assert_eq!(r.spiffe_id, "spiffe://a.example/w");
        assert_eq!(r.parent_id, "spiffe://a.example/spire/server");
        assert_eq!(r.selectors, [Selector::new("unix", "uid:7")]);
        assert_eq!(r.dns_names, ["a", "b", "c"]);
        assert_eq!((r.x509_svid_ttl, r.jwt_svid_ttl), (60, 90));
    }

    #[test]
    fn a_field_is_set_as_its_own_kind_and_no_other_field_is() {
        let set = |field: &str, value: Json| {
            let body = json!({ "field": field, "value": value });
            let mut r = Registration::default();
            Form(&body).change().map(|change| {
                change(&mut r);
                r
            })
        };
        assert!(set("admin", json!(" Yes ")).unwrap().admin);
        assert!(!set("admin", json!("2")).unwrap().admin);
        assert_eq!(set("expiresAt", json!("x")).unwrap().expires_at, 0);
        assert!(set("svidsIssued", json!(1)).is_none());
    }

    #[test]
    fn a_ttl_is_whole_positive_and_ends_within_a_date() {
        let ttl = |v: Json| Form(&json!({ "ttl": v })).token_ttl(0);
        assert_eq!(Form(&json!({})).token_ttl(0), Some(0));
        assert_eq!(ttl(json!(" ")), Some(0));
        assert_eq!(ttl(json!("600")), Some(600));
        assert_eq!(ttl(json!(8_640_000_000_000_i64)), Some(8_640_000_000_000));
        for bad in [json!(0), json!(-1), json!(1.5), json!("x"), json!(1e308)] {
            assert_eq!(ttl(bad.clone()), None, "{bad}");
        }
    }
}
