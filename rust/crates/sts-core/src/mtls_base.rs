// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two write rules between `global.mtlsBaseUrl` and the pinned public
//! issuer: `config.js`'s `mtlsBaseUrlWriteRule()` (#1342) and
//! `publicPinWriteRule()` (#2478). They hold one pair from both sides, so a
//! write in either order cannot reach a state neither allows. A reset is
//! not a write and is not asked: clearing the base first is how an operator
//! unpins both.
//!
//! Both read a companion setting through [`Settings::beside`], as this
//! write leaves it.

use url::Url;

use crate::errors::{codes, ErrorCode};
use crate::settings::{keys, SettingValue, Settings};

/// The rules' answer for a write of `parsed` to `key`, or `None`.
/// `door_asks`: whether a custom `oauth-oidc` listener with a base asks for
/// a client certificate (`mtlsDoorAsks()`).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn problem(
    settings: &Settings,
    key: &str,
    parsed: &SettingValue,
    door_asks: impl Fn() -> bool,
) -> Option<(String, ErrorCode)> {
    let written = trimmed(parsed);
    if key == keys::GLOBAL_MTLS_BASE_URL.as_str() {
        if written.is_empty() {
            return None;
        }
        return base_problem(settings, &written, door_asks)
            .map(|why| (why.to_string(), codes::STS_TLS_0091));
    }
    if key == keys::GLOBAL_PUBLIC_BASE_URL.as_str()
        || key == keys::OAUTH2_ISSUER.as_str()
    {
        return pin_problem(settings, key, &written)
            .map(|why| (why, codes::STS_TLS_0100));
    }
    None
}

fn trimmed(value: &SettingValue) -> String {
    match value {
        SettingValue::Text(text) => text.trim().to_string(),
        _ => String::new(),
    }
}

fn beside(settings: &Settings, key: crate::settings::Key) -> String {
    trimmed(&settings.beside(key.as_str()))
}

/// The host of an origin-shaped setting, or `""` when it is not a URL.
fn origin_host_of(text: &str) -> String {
    Url::parse(text)
        .ok()
        .and_then(|url| url.host_str().map(str::to_lowercase))
        .unwrap_or_default()
}

/// The sentence a non-empty mutual-TLS base is refused for.
fn base_problem(
    settings: &Settings,
    raw: &str,
    door_asks: impl Fn() -> bool,
) -> Option<&'static str> {
    let Ok(parsed) = Url::parse(raw) else {
        return Some("global.mtlsBaseUrl must be an https origin.");
    };
    let host = match parsed.host_str() {
        Some(host) if parsed.scheme() == "https" && !host.is_empty() => {
            host.to_lowercase()
        }
        _ => {
            return Some(
                "global.mtlsBaseUrl must be an https origin with a host.",
            )
        }
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some_and(|p| !p.is_empty())
        || parsed.query().is_some_and(|q| !q.is_empty())
        || parsed.fragment().is_some_and(|f| !f.is_empty())
        || !matches!(parsed.path(), "" | "/")
    {
        return Some(
            "global.mtlsBaseUrl is an origin: no path, query or userinfo.",
        );
    }
    // Two strings for one origin: the parser drops the default port, so
    // only the text as written says `:443` was there.
    let after_scheme = match raw.get(..8) {
        Some(start) if start.eq_ignore_ascii_case("https://") => &raw[8..],
        _ => raw,
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.ends_with(":443") {
        return Some("global.mtlsBaseUrl omits the default port 443.");
    }
    let public = beside(settings, keys::GLOBAL_PUBLIC_BASE_URL);
    let issuer = beside(settings, keys::OAUTH2_ISSUER);
    let issuer_host = origin_host_of(&issuer);
    if !issuer.is_empty() && issuer_host.is_empty() {
        return Some(
            "oauth2.issuer is set and is not a URL, so the mutual-TLS host \
             cannot be checked against the issuer.",
        );
    }
    let pin = if public.is_empty() {
        issuer_host.clone()
    } else {
        origin_host_of(&public)
    };
    if pin.is_empty() {
        return Some(
            "Pin global.publicBaseUrl or oauth2.issuer before \
             global.mtlsBaseUrl. The direct name is not a second issuer.",
        );
    }
    if host == pin || host == issuer_host {
        return Some(
            "global.mtlsBaseUrl must name a different host from the pinned \
             public issuer.",
        );
    }
    let names = settings.beside(keys::TLS_HOSTNAMES.as_str());
    let listed = names.as_list().iter().any(|one| {
        let one = one.trim().to_lowercase();
        let one = one.strip_prefix('[').unwrap_or(&one);
        one.strip_suffix(']').unwrap_or(one) == host
    });
    if !listed {
        return Some(
            "global.mtlsBaseUrl's host must be listed in tls.hostnames, so \
             the listener certificate matches the name a client dials.",
        );
    }
    let main_port_asks = settings.beside(
        keys::TLS_MAIN_PORT_DISABLE_OPTIONAL_CLIENT_CERTIFICATE.as_str(),
    ) != SettingValue::Bool(true);
    if !main_port_asks && !door_asks() {
        return Some(
            "The main port does not ask for a client certificate, and no \
             custom listener does. global.mtlsBaseUrl would advertise a \
             name that cannot see one.",
        );
    }
    None
}

/// Why a write of the public base or the issuer may not land while a
/// mutual-TLS base is set: it would leave no pinned public host, or make
/// the direct name an issuer.
fn pin_problem(
    settings: &Settings,
    key: &str,
    written: &str,
) -> Option<String> {
    let direct = beside(settings, keys::GLOBAL_MTLS_BASE_URL);
    if direct.is_empty() {
        return None;
    }
    let (public, issuer) = if key == keys::GLOBAL_PUBLIC_BASE_URL.as_str() {
        (written.to_string(), beside(settings, keys::OAUTH2_ISSUER))
    } else {
        (
            beside(settings, keys::GLOBAL_PUBLIC_BASE_URL),
            written.to_string(),
        )
    };
    let public_host = origin_host_of(&public);
    let issuer_host = origin_host_of(&issuer);
    let pin = if public.is_empty() {
        &issuer_host
    } else {
        &public_host
    };
    if pin.is_empty() {
        return Some(format!(
            "{} cannot leave the public issuer unpinned while \
             global.mtlsBaseUrl is set: every redirect the direct name sends \
             is built from that pin. Clear global.mtlsBaseUrl first.",
            key
        ));
    }
    // Either pin on the direct host is refused, not only the one in force:
    // a pinned issuer is the issuer whatever the public base says.
    let direct_host = origin_host_of(&direct);
    if *pin == direct_host
        || (!public.is_empty() && public_host == direct_host)
        || (!issuer.is_empty() && issuer_host == direct_host)
    {
        return Some(format!(
            "{} cannot name global.mtlsBaseUrl's host: the direct name is \
             not a second issuer.",
            key
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value as Json};

    fn settings(operator: Json) -> Settings {
        Settings::new(operator, std::collections::HashMap::new())
    }

    fn said(s: &Settings, key: &str, value: &str) -> Option<ErrorCode> {
        s.check_override(key, &json!(value), None).map(|r| r.code)
    }

    #[test]
    fn a_direct_name_beside_a_pinned_issuer() {
        let s = settings(json!({
            "global": { "publicBaseUrl": "https://sts.example" },
            "tls": { "hostnames": "mtls.example, sts.example" }
        }));
        let key = "global.mtlsBaseUrl";
        assert_eq!(said(&s, key, "https://mtls.example"), None);
        assert_eq!(said(&s, key, "https://mtls.example:8443"), None);
        assert_eq!(said(&s, key, ""), None);
        for refused in [
            "mtls.example",
            "http://mtls.example",
            "https://mtls.example:443",
            "HTTPS://mtls.example:443/",
            "https://mtls.example/x",
            "https://u:p@mtls.example",
            "https://sts.example",
            "https://unlisted.example",
        ] {
            let got = said(&s, key, refused);
            assert_eq!(got, Some(codes::STS_TLS_0091), "{}", refused);
        }
    }

    #[test]
    fn the_pin_cannot_leave_or_become_the_direct_name() {
        let s = settings(json!({
            "global": { "publicBaseUrl": "https://sts.example",
                        "mtlsBaseUrl": "https://mtls.example" },
            "tls": { "hostnames": "mtls.example" }
        }));
        for (key, value, want) in [
            ("global.publicBaseUrl", "", Some(codes::STS_TLS_0100)),
            (
                "global.publicBaseUrl",
                "https://mtls.example",
                Some(codes::STS_TLS_0100),
            ),
            (
                "oauth2.issuer",
                "https://mtls.example",
                Some(codes::STS_TLS_0100),
            ),
            ("oauth2.issuer", "https://sts.example", None),
            ("global.publicBaseUrl", "https://other.example", None),
        ] {
            assert_eq!(said(&s, key, value), want, "{} {}", key, value);
        }
    }

    #[test]
    fn nobody_asking_for_a_certificate_refuses_the_base() {
        let s = settings(json!({
            "global": { "publicBaseUrl": "https://sts.example" },
            "tls": { "hostnames": "mtls.example",
                     "mainPortDisableOptionalClientCertificate": true }
        }));
        let base = SettingValue::Text("https://mtls.example".into());
        let ask = |door: bool| {
            problem(&s, "global.mtlsBaseUrl", &base, || door).map(|p| p.1)
        };
        assert_eq!(ask(false), Some(codes::STS_TLS_0091));
        assert_eq!(ask(true), None);
    }
}
